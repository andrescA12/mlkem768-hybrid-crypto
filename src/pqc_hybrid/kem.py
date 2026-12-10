"""ML-KEM-768 (NIST FIPS 203) backend abstraction.

Provides a unified, strictly typed interface for KeyGen, Encaps, and Decaps over
real post-quantum cryptographic backends with automatic priority resolution:

1. ``cryptography`` (OpenSSL 3.5+/4.x native ML-KEM-768 — production-grade, constant-time)
2. ``liboqs`` (``liboqs-python`` C implementation — production/reference)
3. ``kyber-py`` (pure-Python FIPS 203 reference — educational fallback only)
"""

from __future__ import annotations

import importlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

# NIST FIPS 203 Table 2 — ML-KEM-768 (NIST Security Category 3)
MLKEM768_ALGORITHM: str = "ML-KEM-768"
MLKEM768_PUBLIC_KEY_BYTES: int = 1184  # Encapsulation key (ek)
MLKEM768_CIPHERTEXT_BYTES: int = 1088  # Ciphertext (c)
MLKEM768_SHARED_SECRET_BYTES: int = 32  # Shared secret (K)
MLKEM768_SEED_BYTES: int = 64  # FIPS 203 seed (d || z)
MLKEM768_EXPANDED_SECRET_KEY_BYTES: int = 2400  # Expanded decapsulation key (dk)


class SecretKeyFormat(StrEnum):
    """Supported FIPS 203 ML-KEM-768 private key encodings."""

    SEED = "seed"
    EXPANDED = "expanded"


BackendName = Literal["cryptography", "liboqs", "kyber-py"]


class PQCError(Exception):
    """Base exception for all pqc_hybrid cryptographic errors."""


class BackendUnavailableError(PQCError):
    """Raised when no compatible ML-KEM-768 backend is available."""


class InvalidKeyError(PQCError):
    """Raised when a cryptographic key fails format or length validation."""


class InvalidCiphertextError(PQCError):
    """Raised when a KEM ciphertext fails length or structural validation."""


@dataclass(frozen=True, slots=True)
class MLKEM768KeyPair:
    """An ML-KEM-768 keypair bound to a specific backend and secret key representation."""

    public_key: bytes
    secret_key: bytes
    backend: BackendName
    secret_key_format: SecretKeyFormat

    def __post_init__(self) -> None:
        validate_mlkem768_public_key(self.public_key)
        expected_sk_len = (
            MLKEM768_SEED_BYTES
            if self.secret_key_format is SecretKeyFormat.SEED
            else MLKEM768_EXPANDED_SECRET_KEY_BYTES
        )
        if len(self.secret_key) != expected_sk_len:
            raise InvalidKeyError(
                f"Invalid ML-KEM-768 secret key length for format {self.secret_key_format!r}: "
                f"expected {expected_sk_len} bytes, got {len(self.secret_key)}."
            )


@dataclass(frozen=True, slots=True)
class EncapsulationResult:
    """Output of ML-KEM-768 encapsulation.

    Using a typed dataclass prevents accidental swapping of ``ciphertext`` and
    ``shared_secret`` across cryptographic libraries with differing tuple orders.
    """

    ciphertext: bytes
    shared_secret: bytes

    def __post_init__(self) -> None:
        validate_mlkem768_ciphertext(self.ciphertext)
        if len(self.shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
            raise PQCError(
                f"Unexpected ML-KEM-768 shared secret length: "
                f"expected {MLKEM768_SHARED_SECRET_BYTES} bytes, got {len(self.shared_secret)}."
            )


def validate_mlkem768_public_key(public_key: bytes) -> None:
    """Validate that ``public_key`` matches the FIPS 203 ML-KEM-768 encapsulation key size."""
    if not isinstance(public_key, bytes):
        raise InvalidKeyError("ML-KEM-768 public key must be bytes.")
    if len(public_key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise InvalidKeyError(
            f"Invalid ML-KEM-768 public key length: "
            f"expected {MLKEM768_PUBLIC_KEY_BYTES} bytes, got {len(public_key)}."
        )


def validate_mlkem768_ciphertext(ciphertext: bytes) -> None:
    """Validate that ``ciphertext`` matches the FIPS 203 ML-KEM-768 ciphertext size."""
    if not isinstance(ciphertext, bytes):
        raise InvalidCiphertextError("ML-KEM-768 ciphertext must be bytes.")
    if len(ciphertext) != MLKEM768_CIPHERTEXT_BYTES:
        raise InvalidCiphertextError(
            f"Invalid ML-KEM-768 ciphertext length: "
            f"expected {MLKEM768_CIPHERTEXT_BYTES} bytes, got {len(ciphertext)}."
        )


class MLKEM768Backend(ABC):
    """Abstract base interface for ML-KEM-768 (FIPS 203) providers."""

    name: BackendName
    secret_key_format: SecretKeyFormat
    secret_key_bytes: int
    is_production_grade: bool

    @property
    def description(self) -> str:
        """Human-readable description of the active backend."""
        return f"{self.name} (secret_key_format={self.secret_key_format})"

    @abstractmethod
    def keygen(self) -> MLKEM768KeyPair:
        """Generate a fresh ML-KEM-768 keypair."""

    @abstractmethod
    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        """Encapsulate a 32-byte shared secret to ``public_key``."""

    @abstractmethod
    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate ``ciphertext`` with ``secret_key``.

        Per NIST FIPS 203 Section 7.3, valid-length corrupted ciphertexts MUST
        trigger deterministic implicit rejection rather than raising an error.
        """

    def validate_secret_key(self, secret_key: bytes) -> None:
        """Validate ``secret_key`` length against this backend's key representation."""
        if not isinstance(secret_key, bytes):
            raise InvalidKeyError("ML-KEM-768 secret key must be bytes.")
        if len(secret_key) != self.secret_key_bytes:
            raise InvalidKeyError(
                f"Invalid ML-KEM-768 secret key length for backend {self.name!r} "
                f"({self.secret_key_format}): expected {self.secret_key_bytes} bytes, "
                f"got {len(secret_key)}."
            )


class CryptographyMLKEM768Backend(MLKEM768Backend):
    """Priority 1 backend using ``cryptography`` native OpenSSL ML-KEM-768 support.

    Uses the compact 64-byte FIPS 203 seed representation ``(d || z)`` via
    ``MLKEM768PrivateKey.private_bytes_raw()`` and ``from_seed_bytes()``.
    """

    name: BackendName = "cryptography"
    secret_key_format: SecretKeyFormat = SecretKeyFormat.SEED
    secret_key_bytes: int = MLKEM768_SEED_BYTES
    is_production_grade: bool = True

    def __init__(self) -> None:
        try:
            mlkem_mod = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mlkem")
            openssl_mod = importlib.import_module("cryptography.hazmat.backends.openssl.backend")
            cryptography_mod = importlib.import_module("cryptography")
        except Exception as exc:  # pragma: no cover - environment dependent
            raise BackendUnavailableError(
                "Installed 'cryptography' package does not include ML-KEM-768 support."
            ) from exc

        backend = openssl_mod.backend
        if not hasattr(backend, "mlkem_supported") or not backend.mlkem_supported():
            raise BackendUnavailableError(
                "Installed OpenSSL backend inside 'cryptography' does not support ML-KEM-768."
            )

        self._priv_cls: Any = mlkem_mod.MLKEM768PrivateKey
        self._pub_cls: Any = mlkem_mod.MLKEM768PublicKey
        self._crypto_version: str = str(cryptography_mod.__version__)
        self._openssl_version: str = str(backend.openssl_version_text())

    @property
    def description(self) -> str:
        return (
            f"cryptography {self._crypto_version} ({self._openssl_version}, FIPS 203 64-byte seed)"
        )

    def keygen(self) -> MLKEM768KeyPair:
        private_key = self._priv_cls.generate()
        public_bytes: bytes = private_key.public_key().public_bytes_raw()
        seed_bytes: bytes = private_key.private_bytes_raw()
        return MLKEM768KeyPair(
            public_key=public_bytes,
            secret_key=seed_bytes,
            backend=self.name,
            secret_key_format=self.secret_key_format,
        )

    def public_key_from_seed(self, seed: bytes) -> bytes:
        """Deterministically expand a 64-byte FIPS 203 seed into its 1,184-byte public key."""
        self.validate_secret_key(seed)
        private_key = self._priv_cls.from_seed_bytes(seed)
        public_bytes: bytes = private_key.public_key().public_bytes_raw()
        return public_bytes

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        validate_mlkem768_public_key(public_key)
        try:
            pub_obj = self._pub_cls.from_public_bytes(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"Malformed ML-KEM-768 public key: {exc}") from exc
        # Note: cryptography returns (shared_secret, ciphertext).
        shared_secret, ciphertext = pub_obj.encapsulate()
        return EncapsulationResult(ciphertext=bytes(ciphertext), shared_secret=bytes(shared_secret))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        self.validate_secret_key(secret_key)
        validate_mlkem768_ciphertext(ciphertext)
        try:
            priv_obj = self._priv_cls.from_seed_bytes(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"Malformed ML-KEM-768 seed key: {exc}") from exc
        shared_secret: bytes = bytes(priv_obj.decapsulate(ciphertext))
        if len(shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
            raise PQCError("Unexpected decapsulated shared secret length.")
        return shared_secret


class LibOQSMLKEM768Backend(MLKEM768Backend):
    """Priority 2 backend using ``liboqs-python`` (Open Quantum Safe C library)."""

    name: BackendName = "liboqs"
    secret_key_format: SecretKeyFormat = SecretKeyFormat.EXPANDED
    secret_key_bytes: int = MLKEM768_EXPANDED_SECRET_KEY_BYTES
    is_production_grade: bool = True

    def __init__(self) -> None:
        try:
            oqs_mod = importlib.import_module("oqs")
        except Exception as exc:  # pragma: no cover - optional backend
            raise BackendUnavailableError("liboqs-python ('oqs') is not installed.") from exc

        enabled = oqs_mod.get_enabled_kem_mechanisms()
        if MLKEM768_ALGORITHM not in enabled:
            raise BackendUnavailableError("liboqs is installed but ML-KEM-768 is not enabled.")
        self._oqs: Any = oqs_mod

    @property
    def description(self) -> str:
        version = getattr(self._oqs, "oqs_version", lambda: "unknown")()
        return f"liboqs-python (liboqs {version}, expanded 2400-byte dk)"

    def keygen(self) -> MLKEM768KeyPair:
        with self._oqs.KeyEncapsulation(MLKEM768_ALGORITHM) as kem:
            public_key: bytes = bytes(kem.generate_keypair())
            secret_key: bytes = bytes(kem.export_secret_key())
        return MLKEM768KeyPair(
            public_key=public_key,
            secret_key=secret_key,
            backend=self.name,
            secret_key_format=self.secret_key_format,
        )

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        validate_mlkem768_public_key(public_key)
        with self._oqs.KeyEncapsulation(MLKEM768_ALGORITHM) as kem:
            # liboqs returns (ciphertext, shared_secret).
            ciphertext, shared_secret = kem.encap_secret(public_key)
        return EncapsulationResult(ciphertext=bytes(ciphertext), shared_secret=bytes(shared_secret))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        self.validate_secret_key(secret_key)
        validate_mlkem768_ciphertext(ciphertext)
        with self._oqs.KeyEncapsulation(MLKEM768_ALGORITHM, secret_key=secret_key) as kem:
            shared_secret: bytes = bytes(kem.decap_secret(ciphertext))
        return shared_secret


class KyberPyMLKEM768Backend(MLKEM768Backend):
    """Priority 3 reference/educational fallback using pure-Python ``kyber-py``.

    WARNING: Pure-Python implementations are not hardened against timing side-channels
    and are intended strictly for testing/education when compiled C/Rust backends are
    unavailable.
    """

    name: BackendName = "kyber-py"
    secret_key_format: SecretKeyFormat = SecretKeyFormat.EXPANDED
    secret_key_bytes: int = MLKEM768_EXPANDED_SECRET_KEY_BYTES
    is_production_grade: bool = False

    def __init__(self) -> None:
        try:
            mod = importlib.import_module("kyber_py.ml_kem")
            self._kem: Any = mod.ML_KEM_768
        except Exception as exc:  # pragma: no cover - optional backend
            raise BackendUnavailableError("kyber-py is not installed.") from exc

    @property
    def description(self) -> str:
        return "kyber-py (pure-Python reference/educational fallback, expanded 2400-byte dk)"

    def keygen(self) -> MLKEM768KeyPair:
        public_key, secret_key = self._kem.keygen()
        return MLKEM768KeyPair(
            public_key=bytes(public_key),
            secret_key=bytes(secret_key),
            backend=self.name,
            secret_key_format=self.secret_key_format,
        )

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        validate_mlkem768_public_key(public_key)
        # kyber-py returns (shared_secret, ciphertext).
        shared_secret, ciphertext = self._kem.encaps(public_key)
        return EncapsulationResult(ciphertext=bytes(ciphertext), shared_secret=bytes(shared_secret))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        self.validate_secret_key(secret_key)
        validate_mlkem768_ciphertext(ciphertext)
        shared_secret: bytes = bytes(self._kem.decaps(secret_key, ciphertext))
        return shared_secret


_BACKEND_REGISTRY: dict[BackendName, type[MLKEM768Backend]] = {
    "cryptography": CryptographyMLKEM768Backend,
    "liboqs": LibOQSMLKEM768Backend,
    "kyber-py": KyberPyMLKEM768Backend,
}

_PRIORITY_ORDER: tuple[BackendName, ...] = ("cryptography", "liboqs", "kyber-py")
_CACHED_DEFAULT_BACKEND: MLKEM768Backend | None = None


def select_backend(preferred: BackendName | None = None) -> MLKEM768Backend:
    """Resolve and instantiate an ML-KEM-768 backend.

    Args:
        preferred: Optional explicit backend name (``"cryptography"``, ``"liboqs"``,
            or ``"kyber-py"``). When ``None``, probes backends in priority order.

    Raises:
        BackendUnavailableError: If the requested backend (or all backends) are unavailable.
    """
    if preferred is not None:
        if preferred not in _BACKEND_REGISTRY:
            raise BackendUnavailableError(
                f"Unknown ML-KEM-768 backend {preferred!r}. "
                f"Valid choices: {', '.join(_PRIORITY_ORDER)}."
            )
        return _BACKEND_REGISTRY[preferred]()

    errors: list[str] = []
    for name in _PRIORITY_ORDER:
        try:
            return _BACKEND_REGISTRY[name]()
        except BackendUnavailableError as exc:
            errors.append(f"{name}: {exc}")

    raise BackendUnavailableError(
        "No ML-KEM-768 backend available. Attempted in priority order: " + "; ".join(errors)
    )


def get_default_backend() -> MLKEM768Backend:
    """Return the cached highest-priority ML-KEM-768 backend available on this system."""
    global _CACHED_DEFAULT_BACKEND
    if _CACHED_DEFAULT_BACKEND is None:
        _CACHED_DEFAULT_BACKEND = select_backend()
    return _CACHED_DEFAULT_BACKEND


def keygen(backend: MLKEM768Backend | None = None) -> MLKEM768KeyPair:
    """Generate an ML-KEM-768 keypair using the specified or default backend."""
    active = backend or get_default_backend()
    return active.keygen()


def encapsulate(
    public_key: bytes,
    backend: MLKEM768Backend | None = None,
) -> EncapsulationResult:
    """Encapsulate a 32-byte shared secret under an ML-KEM-768 public key."""
    active = backend or get_default_backend()
    return active.encapsulate(public_key)


def decapsulate(
    secret_key: bytes,
    ciphertext: bytes,
    backend: MLKEM768Backend | None = None,
) -> bytes:
    """Decapsulate an ML-KEM-768 ciphertext using ``secret_key``."""
    active = backend or get_default_backend()
    return active.decapsulate(secret_key, ciphertext)
