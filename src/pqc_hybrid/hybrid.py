"""Hybrid Key Encapsulation Mechanism: X25519 + ML-KEM-768 + HKDF-SHA256.

Combines classical elliptic-curve Diffie-Hellman (X25519, RFC 7748) with
post-quantum ML-KEM-768 (NIST FIPS 203) using a transcript-bound HKDF-SHA256
combiner (RFC 5869), aligned with IETF hybrid KEM combiner recommendations
(draft-irtf-cfrg-hybrid-kems / X-Wing):

    IKM  = ss_mlkem || ss_x25519
    Salt = DOMAIN_SALT
    Info = DOMAIN_LABEL || mlkem_ct || x25519_eph_pk || x25519_rcpt_pk || mlkem_rcpt_pk || context
    SS   = HKDF-SHA256(IKM, salt=Salt, info=Info, length=32)

Security properties:
- **Hybrid security:** Remains confidential as long as *either* X25519 or ML-KEM-768
  remains unbroken (mitigates Harvest Now, Decrypt Later while preserving classical assurance).
- **Ciphertext & key binding:** Binding ciphertexts and recipient public keys into the HKDF
  context prevents re-encapsulation and key-substitution attacks.
- **Implicit rejection preservation:** A tampered ML-KEM-768 ciphertext silently produces an
  unrelated pseudorandom shared secret during decapsulation, preventing decapsulation oracles.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pqc_hybrid.kem import (
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_EXPANDED_SECRET_KEY_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    MLKEM768_SEED_BYTES,
    BackendName,
    InvalidCiphertextError,
    InvalidKeyError,
    MLKEM768Backend,
    PQCError,
    SecretKeyFormat,
    get_default_backend,
    select_backend,
    validate_mlkem768_ciphertext,
    validate_mlkem768_public_key,
)

X25519_KEY_BYTES: int = 32
HYBRID_SHARED_SECRET_BYTES: int = 32
KEY_ID_BYTES: int = 8

HYBRID_SUITE_NAME: str = "X25519+ML-KEM-768+HKDF-SHA256"
KEY_FILE_VERSION: int = 1

_HKDF_DOMAIN_SALT: bytes = b"pqc-hybrid-v1:kem-combiner-salt"
_HKDF_DOMAIN_LABEL: bytes = b"pqc-hybrid-v1:X25519+ML-KEM-768:HKDF-SHA256"
_ZERO_32: bytes = b"\x00" * X25519_KEY_BYTES


def compute_key_id(x25519_public_key: bytes, mlkem768_public_key: bytes) -> bytes:
    """Compute a deterministic 8-byte key identifier from the hybrid public key."""
    digest = hashlib.sha256(
        b"pqc-hybrid-v1:key-id:" + x25519_public_key + mlkem768_public_key
    ).digest()
    return digest[:KEY_ID_BYTES]


def compute_key_fingerprint(x25519_public_key: bytes, mlkem768_public_key: bytes) -> str:
    """Compute the full SHA-256 hex fingerprint of a hybrid public key."""
    return hashlib.sha256(
        b"pqc-hybrid-v1:fingerprint:" + x25519_public_key + mlkem768_public_key
    ).hexdigest()


def _validate_x25519_bytes(data: bytes, label: str) -> None:
    if not isinstance(data, bytes):
        raise InvalidKeyError(f"{label} must be bytes.")
    if len(data) != X25519_KEY_BYTES:
        raise InvalidKeyError(
            f"Invalid {label} length: expected {X25519_KEY_BYTES} bytes, got {len(data)}."
        )


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: Any, field: str) -> bytes:
    if not isinstance(text, str):
        raise InvalidKeyError(f"Key field {field!r} must be a base64 string.")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise InvalidKeyError(f"Key field {field!r} is not valid base64: {exc}") from exc


def _write_secure_file(path: Path, content: str, *, sensitive: bool) -> None:
    """Write key file with restrictive permissions when storing private key material."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if sensitive and os.name == "posix":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    else:
        path.write_text(content, encoding="utf-8")
        if sensitive:
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)


@dataclass(frozen=True, slots=True)
class HybridPublicKey:
    """Recipient hybrid public key (X25519 32 B + ML-KEM-768 1,184 B)."""

    x25519_public_key: bytes
    mlkem768_public_key: bytes

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_public_key, "X25519 public key")
        validate_mlkem768_public_key(self.mlkem768_public_key)

    @property
    def key_id(self) -> bytes:
        """8-byte binary identifier for envelope header tagging."""
        return compute_key_id(self.x25519_public_key, self.mlkem768_public_key)

    @property
    def key_id_hex(self) -> str:
        """Hexadecimal representation of ``key_id`` (16 hex chars)."""
        return self.key_id.hex()

    @property
    def fingerprint(self) -> str:
        """Full 64-char SHA-256 hex fingerprint of the hybrid public key."""
        return compute_key_fingerprint(self.x25519_public_key, self.mlkem768_public_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "pqc-hybrid-public-key",
            "version": KEY_FILE_VERSION,
            "suite": HYBRID_SUITE_NAME,
            "key_id": self.key_id_hex,
            "fingerprint_sha256": self.fingerprint,
            "x25519_public_key_b64": _b64encode(self.x25519_public_key),
            "mlkem768_public_key_b64": _b64encode(self.mlkem768_public_key),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        _write_secure_file(target, self.to_json(), sensitive=False)
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HybridPublicKey:
        if not isinstance(data, dict):
            raise InvalidKeyError("Public key JSON must be an object.")
        if data.get("type") != "pqc-hybrid-public-key":
            raise InvalidKeyError(f"Unexpected public key type: {data.get('type')!r}.")
        if data.get("version") != KEY_FILE_VERSION:
            raise InvalidKeyError(f"Unsupported public key version: {data.get('version')!r}.")
        if data.get("suite") != HYBRID_SUITE_NAME:
            raise InvalidKeyError(f"Unsupported key suite: {data.get('suite')!r}.")

        x25519_pk = _b64decode(data.get("x25519_public_key_b64"), "x25519_public_key_b64")
        mlkem_pk = _b64decode(data.get("mlkem768_public_key_b64"), "mlkem768_public_key_b64")
        pub = cls(x25519_public_key=x25519_pk, mlkem768_public_key=mlkem_pk)

        expected_id = data.get("key_id")
        if expected_id is not None and expected_id != pub.key_id_hex:
            raise InvalidKeyError(
                f"Public key integrity mismatch: key_id {expected_id!r} != {pub.key_id_hex!r}."
            )
        return pub

    @classmethod
    def from_json(cls, payload: str) -> HybridPublicKey:
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise InvalidKeyError(f"Invalid public key JSON: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: str | Path) -> HybridPublicKey:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class HybridPrivateKey:
    """Recipient hybrid private key containing both classical and ML-KEM-768 secrets."""

    x25519_private_key: bytes
    mlkem768_secret_key: bytes
    public_key: HybridPublicKey
    backend: BackendName
    mlkem_secret_format: SecretKeyFormat

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_private_key, "X25519 private key")
        expected_sk_len = (
            MLKEM768_SEED_BYTES
            if self.mlkem_secret_format is SecretKeyFormat.SEED
            else MLKEM768_EXPANDED_SECRET_KEY_BYTES
        )
        if not isinstance(self.mlkem768_secret_key, bytes):
            raise InvalidKeyError("ML-KEM-768 secret key must be bytes.")
        if len(self.mlkem768_secret_key) != expected_sk_len:
            raise InvalidKeyError(
                f"Invalid ML-KEM-768 secret key length for format {self.mlkem_secret_format!r}: "
                f"expected {expected_sk_len} bytes, got {len(self.mlkem768_secret_key)}."
            )
        # Verify the X25519 private key derives the exact embedded X25519 public key.
        derived_x25519_pub = (
            X25519PrivateKey.from_private_bytes(self.x25519_private_key)
            .public_key()
            .public_bytes_raw()
        )
        if not hmac.compare_digest(derived_x25519_pub, self.public_key.x25519_public_key):
            raise InvalidKeyError(
                "X25519 private key does not match the embedded X25519 public key."
            )

    @property
    def key_id(self) -> bytes:
        return self.public_key.key_id

    @property
    def key_id_hex(self) -> str:
        return self.public_key.key_id_hex

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "pqc-hybrid-private-key",
            "version": KEY_FILE_VERSION,
            "suite": HYBRID_SUITE_NAME,
            "key_id": self.key_id_hex,
            "backend": self.backend,
            "mlkem_secret_format": self.mlkem_secret_format.value,
            "x25519_private_key_b64": _b64encode(self.x25519_private_key),
            "mlkem768_secret_key_b64": _b64encode(self.mlkem768_secret_key),
            "public_key": self.public_key.to_dict(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        _write_secure_file(target, self.to_json(), sensitive=True)
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HybridPrivateKey:
        if not isinstance(data, dict):
            raise InvalidKeyError("Private key JSON must be an object.")
        if data.get("type") != "pqc-hybrid-private-key":
            raise InvalidKeyError(f"Unexpected private key type: {data.get('type')!r}.")
        if data.get("version") != KEY_FILE_VERSION:
            raise InvalidKeyError(f"Unsupported private key version: {data.get('version')!r}.")
        if data.get("suite") != HYBRID_SUITE_NAME:
            raise InvalidKeyError(f"Unsupported key suite: {data.get('suite')!r}.")

        backend_name = data.get("backend")
        if backend_name not in ("cryptography", "liboqs", "kyber-py"):
            raise InvalidKeyError(f"Unsupported backend in private key: {backend_name!r}.")

        raw_sk_format = data.get("mlkem_secret_format")
        if not isinstance(raw_sk_format, str):
            raise InvalidKeyError(f"Unsupported ML-KEM secret format: {raw_sk_format!r}.")
        try:
            sk_format = SecretKeyFormat(raw_sk_format)
        except ValueError as exc:
            raise InvalidKeyError(f"Unsupported ML-KEM secret format: {raw_sk_format!r}.") from exc

        pub_data = data.get("public_key")
        if not isinstance(pub_data, dict):
            raise InvalidKeyError("Private key JSON is missing embedded 'public_key' object.")
        public_key = HybridPublicKey.from_dict(pub_data)

        x25519_sk = _b64decode(data.get("x25519_private_key_b64"), "x25519_private_key_b64")
        mlkem_sk = _b64decode(data.get("mlkem768_secret_key_b64"), "mlkem768_secret_key_b64")

        priv = cls(
            x25519_private_key=x25519_sk,
            mlkem768_secret_key=mlkem_sk,
            public_key=public_key,
            backend=backend_name,
            mlkem_secret_format=sk_format,
        )
        expected_id = data.get("key_id")
        if expected_id is not None and expected_id != priv.key_id_hex:
            raise InvalidKeyError(
                f"Private key integrity mismatch: key_id {expected_id!r} != {priv.key_id_hex!r}."
            )
        return priv

    @classmethod
    def from_json(cls, payload: str) -> HybridPrivateKey:
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise InvalidKeyError(f"Invalid private key JSON: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: str | Path) -> HybridPrivateKey:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class HybridKeyPair:
    """Paired hybrid public and private keys."""

    public_key: HybridPublicKey
    private_key: HybridPrivateKey


@dataclass(frozen=True, slots=True)
class HybridEncapsulation:
    """Output of hybrid KEM encapsulation."""

    x25519_ephemeral_public_key: bytes
    mlkem768_ciphertext: bytes
    shared_secret: bytes

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_ephemeral_public_key, "ephemeral X25519 public key")
        validate_mlkem768_ciphertext(self.mlkem768_ciphertext)
        if len(self.shared_secret) != HYBRID_SHARED_SECRET_BYTES:
            raise PQCError(
                f"Unexpected hybrid shared secret length: {len(self.shared_secret)} bytes."
            )


def _derive_hybrid_shared_secret(
    *,
    ss_mlkem: bytes,
    ss_x25519: bytes,
    mlkem_ciphertext: bytes,
    x25519_ephemeral_pk: bytes,
    recipient_public_key: HybridPublicKey,
    context: bytes = b"",
) -> bytes:
    """Combine ML-KEM-768 and X25519 shared secrets via transcript-bound HKDF-SHA256."""
    ikm = ss_mlkem + ss_x25519
    info = b"".join(
        (
            _HKDF_DOMAIN_LABEL,
            mlkem_ciphertext,
            x25519_ephemeral_pk,
            recipient_public_key.x25519_public_key,
            recipient_public_key.mlkem768_public_key,
            context,
        )
    )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=HYBRID_SHARED_SECRET_BYTES,
        salt=_HKDF_DOMAIN_SALT,
        info=info,
    )
    return hkdf.derive(ikm)


def generate_hybrid_keypair(backend: MLKEM768Backend | None = None) -> HybridKeyPair:
    """Generate a fresh hybrid X25519 + ML-KEM-768 keypair."""
    active_backend = backend or get_default_backend()

    x25519_sk_obj = X25519PrivateKey.generate()
    x25519_sk_bytes = x25519_sk_obj.private_bytes_raw()
    x25519_pk_bytes = x25519_sk_obj.public_key().public_bytes_raw()

    mlkem_kp = active_backend.keygen()

    public_key = HybridPublicKey(
        x25519_public_key=x25519_pk_bytes,
        mlkem768_public_key=mlkem_kp.public_key,
    )
    private_key = HybridPrivateKey(
        x25519_private_key=x25519_sk_bytes,
        mlkem768_secret_key=mlkem_kp.secret_key,
        public_key=public_key,
        backend=mlkem_kp.backend,
        mlkem_secret_format=mlkem_kp.secret_key_format,
    )
    return HybridKeyPair(public_key=public_key, private_key=private_key)


def hybrid_encapsulate(
    recipient_public_key: HybridPublicKey,
    *,
    context: bytes = b"",
    backend: MLKEM768Backend | None = None,
) -> HybridEncapsulation:
    """Encapsulate a 32-byte hybrid shared secret to ``recipient_public_key``."""
    active_backend = backend or get_default_backend()

    # 1. Classical X25519 ephemeral ECDH
    try:
        rcpt_x25519_pub = X25519PublicKey.from_public_bytes(recipient_public_key.x25519_public_key)
    except ValueError as exc:
        raise InvalidKeyError(f"Malformed recipient X25519 public key: {exc}") from exc

    ephemeral_x25519_sk = X25519PrivateKey.generate()
    ephemeral_x25519_pk = ephemeral_x25519_sk.public_key().public_bytes_raw()

    try:
        ss_x25519 = ephemeral_x25519_sk.exchange(rcpt_x25519_pub)
    except ValueError as exc:
        raise InvalidKeyError(f"X25519 exchange rejected low-order public key: {exc}") from exc

    if hmac.compare_digest(ss_x25519, _ZERO_32):
        raise InvalidKeyError("X25519 produced an all-zero shared secret (low-order point).")

    # 2. Post-quantum ML-KEM-768 encapsulation
    mlkem_res = active_backend.encapsulate(recipient_public_key.mlkem768_public_key)

    # 3. Transcript-bound HKDF-SHA256 hybrid combiner
    ss_hybrid = _derive_hybrid_shared_secret(
        ss_mlkem=mlkem_res.shared_secret,
        ss_x25519=ss_x25519,
        mlkem_ciphertext=mlkem_res.ciphertext,
        x25519_ephemeral_pk=ephemeral_x25519_pk,
        recipient_public_key=recipient_public_key,
        context=context,
    )

    return HybridEncapsulation(
        x25519_ephemeral_public_key=ephemeral_x25519_pk,
        mlkem768_ciphertext=mlkem_res.ciphertext,
        shared_secret=ss_hybrid,
    )


def hybrid_decapsulate(
    recipient_private_key: HybridPrivateKey,
    *,
    x25519_ephemeral_public_key: bytes,
    mlkem768_ciphertext: bytes,
    context: bytes = b"",
    backend: MLKEM768Backend | None = None,
) -> bytes:
    """Decapsulate a 32-byte hybrid shared secret using ``recipient_private_key``.

    If ``mlkem768_ciphertext`` has the valid FIPS 203 length (1,088 bytes) but has
    been tampered with, ML-KEM-768 performs implicit rejection and this function
    returns a deterministic unrelated 32-byte shared secret without raising an error.
    """
    _validate_x25519_bytes(x25519_ephemeral_public_key, "ephemeral X25519 public key")
    validate_mlkem768_ciphertext(mlkem768_ciphertext)

    active_backend = backend or _resolve_backend_for_private_key(recipient_private_key)

    # 1. Classical X25519 ECDH
    try:
        rcpt_x25519_sk = X25519PrivateKey.from_private_bytes(
            recipient_private_key.x25519_private_key
        )
        eph_x25519_pub = X25519PublicKey.from_public_bytes(x25519_ephemeral_public_key)
        ss_x25519 = rcpt_x25519_sk.exchange(eph_x25519_pub)
    except ValueError as exc:
        raise InvalidCiphertextError(f"Invalid ephemeral X25519 public key: {exc}") from exc

    if hmac.compare_digest(ss_x25519, _ZERO_32):
        raise InvalidCiphertextError("Ephemeral X25519 key produced an all-zero shared secret.")

    # 2. Post-quantum ML-KEM-768 decapsulation (preserves FIPS 203 implicit rejection)
    ss_mlkem = active_backend.decapsulate(
        recipient_private_key.mlkem768_secret_key,
        mlkem768_ciphertext,
    )

    # 3. Transcript-bound HKDF-SHA256 hybrid combiner
    return _derive_hybrid_shared_secret(
        ss_mlkem=ss_mlkem,
        ss_x25519=ss_x25519,
        mlkem_ciphertext=mlkem768_ciphertext,
        x25519_ephemeral_pk=x25519_ephemeral_public_key,
        recipient_public_key=recipient_private_key.public_key,
        context=context,
    )


def _resolve_backend_for_private_key(private_key: HybridPrivateKey) -> MLKEM768Backend:
    """Pick a backend compatible with the private key's secret key representation."""
    default = get_default_backend()
    if default.secret_key_format == private_key.mlkem_secret_format:
        return default
    return select_backend(private_key.backend)


__all__ = [
    "HYBRID_SHARED_SECRET_BYTES",
    "HYBRID_SUITE_NAME",
    "KEY_FILE_VERSION",
    "KEY_ID_BYTES",
    "MLKEM768_CIPHERTEXT_BYTES",
    "MLKEM768_PUBLIC_KEY_BYTES",
    "X25519_KEY_BYTES",
    "HybridEncapsulation",
    "HybridKeyPair",
    "HybridPrivateKey",
    "HybridPublicKey",
    "compute_key_fingerprint",
    "compute_key_id",
    "generate_hybrid_keypair",
    "hybrid_decapsulate",
    "hybrid_encapsulate",
]
