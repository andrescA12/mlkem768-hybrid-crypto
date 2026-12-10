"""Abstracción de backends para ML-KEM-768 (NIST FIPS 203).

Ofrece una interfaz unificada y con tipado estricto para KeyGen, Encaps y Decaps
sobre backends criptográficos reales con selección automática por prioridad:

1. ``cryptography`` (soporte nativo OpenSSL 3.5+/4.x — apto para producción, tiempo constante)
2. ``liboqs`` (``liboqs-python`` en C — producción / referencia)
3. ``kyber-py`` (implementación de referencia en Python puro — solo uso educativo)
"""

from __future__ import annotations

import importlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

# Tabla 2 de NIST FIPS 203 — ML-KEM-768 (Categoría de seguridad 3)
MLKEM768_ALGORITHM: str = "ML-KEM-768"
MLKEM768_PUBLIC_KEY_BYTES: int = 1184  # Clave de encapsulación (ek)
MLKEM768_CIPHERTEXT_BYTES: int = 1088  # Texto cifrado (c)
MLKEM768_SHARED_SECRET_BYTES: int = 32  # Secreto compartido (K)
MLKEM768_SEED_BYTES: int = 64  # Semilla FIPS 203 (d || z)
MLKEM768_EXPANDED_SECRET_KEY_BYTES: int = 2400  # Clave de desencapsulación expandida (dk)


class SecretKeyFormat(StrEnum):
    """Formatos soportados para la clave privada ML-KEM-768 (FIPS 203)."""

    SEED = "seed"
    EXPANDED = "expanded"


BackendName = Literal["cryptography", "liboqs", "kyber-py"]


class PQCError(Exception):
    """Excepción base para todos los errores criptográficos de pqc_hybrid."""


class BackendUnavailableError(PQCError):
    """Se lanza cuando no hay ningún backend compatible con ML-KEM-768 disponible."""


class InvalidKeyError(PQCError):
    """Se lanza cuando una clave criptográfica no cumple el formato o tamaño esperado."""


class InvalidCiphertextError(PQCError):
    """Se lanza cuando un ciphertext KEM falla la validación de longitud o estructura."""


@dataclass(frozen=True, slots=True)
class MLKEM768KeyPair:
    """Par de claves ML-KEM-768 asociado a un backend y formato de clave privada."""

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
                f"Longitud inválida para clave privada ML-KEM-768 en formato "
                f"{self.secret_key_format!r}: se esperaban {expected_sk_len} bytes, "
                f"se recibieron {len(self.secret_key)}."
            )


@dataclass(frozen=True, slots=True)
class EncapsulationResult:
    """Resultado de la encapsulación ML-KEM-768.

    Usar una dataclass inmutable evita intercambiar por accidente ``ciphertext`` y
    ``shared_secret`` entre librerías que devuelven tuplas en distinto orden.
    """

    ciphertext: bytes
    shared_secret: bytes

    def __post_init__(self) -> None:
        validate_mlkem768_ciphertext(self.ciphertext)
        if len(self.shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
            raise PQCError(
                f"Longitud inesperada del secreto compartido ML-KEM-768: "
                f"se esperaban {MLKEM768_SHARED_SECRET_BYTES} bytes, "
                f"se recibieron {len(self.shared_secret)}."
            )


def validate_mlkem768_public_key(public_key: bytes) -> None:
    """Valida que ``public_key`` tenga exactamente el tamaño oficial FIPS 203 (1,184 B)."""
    if not isinstance(public_key, bytes):
        raise InvalidKeyError("La clave pública ML-KEM-768 debe ser de tipo bytes.")
    if len(public_key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise InvalidKeyError(
            f"Longitud inválida de clave pública ML-KEM-768: "
            f"se esperaban {MLKEM768_PUBLIC_KEY_BYTES} bytes, se recibieron {len(public_key)}."
        )


def validate_mlkem768_ciphertext(ciphertext: bytes) -> None:
    """Valida que ``ciphertext`` tenga exactamente el tamaño oficial FIPS 203 (1,088 B)."""
    if not isinstance(ciphertext, bytes):
        raise InvalidCiphertextError("El ciphertext ML-KEM-768 debe ser de tipo bytes.")
    if len(ciphertext) != MLKEM768_CIPHERTEXT_BYTES:
        raise InvalidCiphertextError(
            f"Longitud inválida de ciphertext ML-KEM-768: "
            f"se esperaban {MLKEM768_CIPHERTEXT_BYTES} bytes, se recibieron {len(ciphertext)}."
        )


class MLKEM768Backend(ABC):
    """Interfaz base abstracta para proveedores de ML-KEM-768 (FIPS 203)."""

    name: BackendName
    secret_key_format: SecretKeyFormat
    secret_key_bytes: int
    is_production_grade: bool

    @property
    def description(self) -> str:
        """Descripción legible del backend activo."""
        return f"{self.name} (formato_clave_privada={self.secret_key_format})"

    @abstractmethod
    def keygen(self) -> MLKEM768KeyPair:
        """Genera un nuevo par de claves ML-KEM-768."""

    @abstractmethod
    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        """Encapsula un secreto compartido de 32 bytes usando ``public_key``."""

    @abstractmethod
    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Desencapsula ``ciphertext`` con ``secret_key``.

        Según NIST FIPS 203 Sección 7.3, un ciphertext de longitud válida pero
        alterado DEBE disparar rechazo implícito determinista en lugar de lanzar error.
        """

    def validate_secret_key(self, secret_key: bytes) -> None:
        """Valida la longitud de ``secret_key`` según el formato del backend."""
        if not isinstance(secret_key, bytes):
            raise InvalidKeyError("La clave privada ML-KEM-768 debe ser de tipo bytes.")
        if len(secret_key) != self.secret_key_bytes:
            raise InvalidKeyError(
                f"Longitud inválida de clave privada ML-KEM-768 para el backend {self.name!r} "
                f"({self.secret_key_format}): se esperaban {self.secret_key_bytes} bytes, "
                f"se recibieron {len(secret_key)}."
            )


class CryptographyMLKEM768Backend(MLKEM768Backend):
    """Backend Prioridad 1 usando soporte nativo ML-KEM-768 de ``cryptography`` (OpenSSL).

    Utiliza la semilla compacta FIPS 203 de 64 bytes ``(d || z)`` mediante
    ``MLKEM768PrivateKey.private_bytes_raw()`` y ``from_seed_bytes()``.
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
        except Exception as exc:  # pragma: no cover - depende del entorno
            raise BackendUnavailableError(
                "La versión instalada de 'cryptography' no incluye soporte para ML-KEM-768."
            ) from exc

        backend = openssl_mod.backend
        if not hasattr(backend, "mlkem_supported") or not backend.mlkem_supported():
            raise BackendUnavailableError(
                "El backend OpenSSL dentro de 'cryptography' no soporta ML-KEM-768."
            )

        self._priv_cls: Any = mlkem_mod.MLKEM768PrivateKey
        self._pub_cls: Any = mlkem_mod.MLKEM768PublicKey
        self._crypto_version: str = str(cryptography_mod.__version__)
        self._openssl_version: str = str(backend.openssl_version_text())

    @property
    def description(self) -> str:
        return (
            f"cryptography {self._crypto_version} ({self._openssl_version}, "
            "semilla FIPS 203 de 64 bytes)"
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
        """Expande de forma determinista una semilla FIPS 203 de 64 B a su ek de 1,184 B."""
        self.validate_secret_key(seed)
        private_key = self._priv_cls.from_seed_bytes(seed)
        public_bytes: bytes = private_key.public_key().public_bytes_raw()
        return public_bytes

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        validate_mlkem768_public_key(public_key)
        try:
            pub_obj = self._pub_cls.from_public_bytes(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"Clave pública ML-KEM-768 mal formada: {exc}") from exc
        # Nota: cryptography devuelve (shared_secret, ciphertext).
        shared_secret, ciphertext = pub_obj.encapsulate()
        return EncapsulationResult(ciphertext=bytes(ciphertext), shared_secret=bytes(shared_secret))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        self.validate_secret_key(secret_key)
        validate_mlkem768_ciphertext(ciphertext)
        try:
            priv_obj = self._priv_cls.from_seed_bytes(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"Semilla privada ML-KEM-768 mal formada: {exc}") from exc
        shared_secret: bytes = bytes(priv_obj.decapsulate(ciphertext))
        if len(shared_secret) != MLKEM768_SHARED_SECRET_BYTES:
            raise PQCError("Longitud inesperada del secreto compartido desencapsulado.")
        return shared_secret


class LibOQSMLKEM768Backend(MLKEM768Backend):
    """Backend Prioridad 2 usando ``liboqs-python`` (librería C de Open Quantum Safe)."""

    name: BackendName = "liboqs"
    secret_key_format: SecretKeyFormat = SecretKeyFormat.EXPANDED
    secret_key_bytes: int = MLKEM768_EXPANDED_SECRET_KEY_BYTES
    is_production_grade: bool = True

    def __init__(self) -> None:
        try:
            oqs_mod = importlib.import_module("oqs")
        except Exception as exc:  # pragma: no cover - backend opcional
            raise BackendUnavailableError("liboqs-python ('oqs') no está instalado.") from exc

        enabled = oqs_mod.get_enabled_kem_mechanisms()
        if MLKEM768_ALGORITHM not in enabled:
            raise BackendUnavailableError(
                "liboqs está instalado pero ML-KEM-768 no está habilitado."
            )
        self._oqs: Any = oqs_mod

    @property
    def description(self) -> str:
        version = getattr(self._oqs, "oqs_version", lambda: "desconocida")()
        return f"liboqs-python (liboqs {version}, dk expandida de 2,400 bytes)"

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
            # liboqs devuelve (ciphertext, shared_secret).
            ciphertext, shared_secret = kem.encap_secret(public_key)
        return EncapsulationResult(ciphertext=bytes(ciphertext), shared_secret=bytes(shared_secret))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        self.validate_secret_key(secret_key)
        validate_mlkem768_ciphertext(ciphertext)
        with self._oqs.KeyEncapsulation(MLKEM768_ALGORITHM, secret_key=secret_key) as kem:
            shared_secret: bytes = bytes(kem.decap_secret(ciphertext))
        return shared_secret


class KyberPyMLKEM768Backend(MLKEM768Backend):
    """Backend Prioridad 3 de referencia/educativo en Python puro usando ``kyber-py``.

    ADVERTENCIA: Las implementaciones en Python puro no están protegidas contra
    ataques de canal lateral por tiempo (timing) y se recomiendan únicamente para
    pruebas o aprendizaje cuando no hay librerías C/Rust disponibles.
    """

    name: BackendName = "kyber-py"
    secret_key_format: SecretKeyFormat = SecretKeyFormat.EXPANDED
    secret_key_bytes: int = MLKEM768_EXPANDED_SECRET_KEY_BYTES
    is_production_grade: bool = False

    def __init__(self) -> None:
        try:
            mod = importlib.import_module("kyber_py.ml_kem")
            self._kem: Any = mod.ML_KEM_768
        except Exception as exc:  # pragma: no cover - backend opcional
            raise BackendUnavailableError("kyber-py no está instalado.") from exc

    @property
    def description(self) -> str:
        return "kyber-py (referencia/educativo en Python puro, dk expandida de 2,400 bytes)"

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
        # kyber-py devuelve (shared_secret, ciphertext).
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
    """Resuelve e instancia un backend ML-KEM-768.

    Args:
        preferred: Nombre explícito opcional (``"cryptography"``, ``"liboqs"`` o
            ``"kyber-py"``). Si es ``None``, prueba los backends por prioridad.

    Raises:
        BackendUnavailableError: Si el backend solicitado (o todos) no están disponibles.
    """
    if preferred is not None:
        if preferred not in _BACKEND_REGISTRY:
            raise BackendUnavailableError(
                f"Backend ML-KEM-768 desconocido: {preferred!r}. "
                f"Opciones válidas: {', '.join(_PRIORITY_ORDER)}."
            )
        return _BACKEND_REGISTRY[preferred]()

    errors: list[str] = []
    for name in _PRIORITY_ORDER:
        try:
            return _BACKEND_REGISTRY[name]()
        except BackendUnavailableError as exc:
            errors.append(f"{name}: {exc}")

    raise BackendUnavailableError(
        "No hay ningún backend ML-KEM-768 disponible. Se intentaron en orden: " + "; ".join(errors)
    )


def get_default_backend() -> MLKEM768Backend:
    """Devuelve (en caché) el backend ML-KEM-768 de mayor prioridad disponible."""
    global _CACHED_DEFAULT_BACKEND
    if _CACHED_DEFAULT_BACKEND is None:
        _CACHED_DEFAULT_BACKEND = select_backend()
    return _CACHED_DEFAULT_BACKEND


def keygen(backend: MLKEM768Backend | None = None) -> MLKEM768KeyPair:
    """Genera un par de claves ML-KEM-768 usando el backend indicado o el predeterminado."""
    active = backend or get_default_backend()
    return active.keygen()


def encapsulate(
    public_key: bytes,
    backend: MLKEM768Backend | None = None,
) -> EncapsulationResult:
    """Encapsula un secreto compartido de 32 bytes bajo una clave pública ML-KEM-768."""
    active = backend or get_default_backend()
    return active.encapsulate(public_key)


def decapsulate(
    secret_key: bytes,
    ciphertext: bytes,
    backend: MLKEM768Backend | None = None,
) -> bytes:
    """Desencapsula un ciphertext ML-KEM-768 utilizando ``secret_key``."""
    active = backend or get_default_backend()
    return active.decapsulate(secret_key, ciphertext)
