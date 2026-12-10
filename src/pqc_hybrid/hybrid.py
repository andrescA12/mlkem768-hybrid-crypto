"""Mecanismo híbrido de encapsulación de claves: X25519 + ML-KEM-768 + HKDF-SHA256.

Combina Diffie-Hellman clásico sobre curva elíptica (X25519, RFC 7748) con
ML-KEM-768 postcuántico (NIST FIPS 203) mediante un combinador HKDF-SHA256
(RFC 5869) vinculado a toda la transcripción (alineado con
draft-irtf-cfrg-hybrid-kems / X-Wing):

    IKM  = ss_mlkem || ss_x25519
    Salt = DOMAIN_SALT
    Info = DOMAIN_LABEL || mlkem_ct || x25519_eph_pk || x25519_rcpt_pk || mlkem_rcpt_pk || context
    SS   = HKDF-SHA256(IKM, salt=Salt, info=Info, length=32)

Propiedades de seguridad:
- **Seguridad híbrida:** mantiene la confidencialidad mientras *al menos uno* de
  X25519 o ML-KEM-768 siga siendo seguro (mitiga *Harvest Now, Decrypt Later* sin
  renunciar al respaldo clásico).
- **Vinculación de claves y ciphertext:** incluir ciphertexts y claves públicas en
  HKDF ``info`` evita ataques de re-encapsulación y sustitución de claves.
- **Rechazo implícito intacto:** un ciphertext ML-KEM-768 alterado produce en
  silencio un secreto compartido distinto e impredecible, evitando oráculos.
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
    """Calcula un identificador determinista de 8 bytes a partir de la clave pública híbrida."""
    digest = hashlib.sha256(
        b"pqc-hybrid-v1:key-id:" + x25519_public_key + mlkem768_public_key
    ).digest()
    return digest[:KEY_ID_BYTES]


def compute_key_fingerprint(x25519_public_key: bytes, mlkem768_public_key: bytes) -> str:
    """Calcula la huella digital completa SHA-256 en hexadecimal de la clave pública."""
    return hashlib.sha256(
        b"pqc-hybrid-v1:fingerprint:" + x25519_public_key + mlkem768_public_key
    ).hexdigest()


def _validate_x25519_bytes(data: bytes, label: str) -> None:
    if not isinstance(data, bytes):
        raise InvalidKeyError(f"{label} debe ser de tipo bytes.")
    if len(data) != X25519_KEY_BYTES:
        raise InvalidKeyError(
            f"Longitud inválida para {label}: se esperaban {X25519_KEY_BYTES} bytes, "
            f"se recibieron {len(data)}."
        )


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: Any, field: str) -> bytes:
    if not isinstance(text, str):
        raise InvalidKeyError(f"El campo {field!r} debe ser una cadena base64.")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise InvalidKeyError(f"El campo {field!r} no contiene base64 válido: {exc}") from exc


def _write_secure_file(path: Path, content: str, *, sensitive: bool) -> None:
    """Guarda un archivo de clave aplicando permisos restrictivos si contiene material privado."""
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
    """Clave pública híbrida del receptor (X25519 de 32 B + ML-KEM-768 de 1,184 B)."""

    x25519_public_key: bytes
    mlkem768_public_key: bytes

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_public_key, "la clave pública X25519")
        validate_mlkem768_public_key(self.mlkem768_public_key)

    @property
    def key_id(self) -> bytes:
        """Identificador binario de 8 bytes incluido en el encabezado del sobre."""
        return compute_key_id(self.x25519_public_key, self.mlkem768_public_key)

    @property
    def key_id_hex(self) -> str:
        """Representación hexadecimal de ``key_id`` (16 caracteres)."""
        return self.key_id.hex()

    @property
    def fingerprint(self) -> str:
        """Huella digital SHA-256 completa (64 caracteres hexadecimales)."""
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
            raise InvalidKeyError("El JSON de la clave pública debe ser un objeto.")
        if data.get("type") != "pqc-hybrid-public-key":
            raise InvalidKeyError(f"Tipo de clave pública inesperado: {data.get('type')!r}.")
        if data.get("version") != KEY_FILE_VERSION:
            raise InvalidKeyError(
                f"Versión de clave pública no soportada: {data.get('version')!r}."
            )
        if data.get("suite") != HYBRID_SUITE_NAME:
            raise InvalidKeyError(f"Suite criptográfica no soportada: {data.get('suite')!r}.")

        x25519_pk = _b64decode(data.get("x25519_public_key_b64"), "x25519_public_key_b64")
        mlkem_pk = _b64decode(data.get("mlkem768_public_key_b64"), "mlkem768_public_key_b64")
        pub = cls(x25519_public_key=x25519_pk, mlkem768_public_key=mlkem_pk)

        expected_id = data.get("key_id")
        if expected_id is not None and expected_id != pub.key_id_hex:
            raise InvalidKeyError(
                f"Error de integridad en clave pública: "
                f"key_id {expected_id!r} != {pub.key_id_hex!r}."
            )
        return pub

    @classmethod
    def from_json(cls, payload: str) -> HybridPublicKey:
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise InvalidKeyError(f"JSON inválido en archivo de clave pública: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: str | Path) -> HybridPublicKey:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class HybridPrivateKey:
    """Clave privada híbrida del receptor (secretos X25519 y ML-KEM-768)."""

    x25519_private_key: bytes
    mlkem768_secret_key: bytes
    public_key: HybridPublicKey
    backend: BackendName
    mlkem_secret_format: SecretKeyFormat

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_private_key, "la clave privada X25519")
        expected_sk_len = (
            MLKEM768_SEED_BYTES
            if self.mlkem_secret_format is SecretKeyFormat.SEED
            else MLKEM768_EXPANDED_SECRET_KEY_BYTES
        )
        if not isinstance(self.mlkem768_secret_key, bytes):
            raise InvalidKeyError("La clave privada ML-KEM-768 debe ser de tipo bytes.")
        if len(self.mlkem768_secret_key) != expected_sk_len:
            raise InvalidKeyError(
                f"Longitud inválida para clave privada ML-KEM-768 en formato "
                f"{self.mlkem_secret_format!r}: se esperaban {expected_sk_len} bytes, "
                f"se recibieron {len(self.mlkem768_secret_key)}."
            )
        # Verifica que la clave privada X25519 corresponda exactamente a la pública embebida.
        derived_x25519_pub = (
            X25519PrivateKey.from_private_bytes(self.x25519_private_key)
            .public_key()
            .public_bytes_raw()
        )
        if not hmac.compare_digest(derived_x25519_pub, self.public_key.x25519_public_key):
            raise InvalidKeyError(
                "La clave privada X25519 no coincide con la clave pública X25519 embebida."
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
            raise InvalidKeyError("El JSON de la clave privada debe ser un objeto.")
        if data.get("type") != "pqc-hybrid-private-key":
            raise InvalidKeyError(f"Tipo de clave privada inesperado: {data.get('type')!r}.")
        if data.get("version") != KEY_FILE_VERSION:
            raise InvalidKeyError(
                f"Versión de clave privada no soportada: {data.get('version')!r}."
            )
        if data.get("suite") != HYBRID_SUITE_NAME:
            raise InvalidKeyError(f"Suite criptográfica no soportada: {data.get('suite')!r}.")

        backend_name = data.get("backend")
        if backend_name not in ("cryptography", "liboqs", "kyber-py"):
            raise InvalidKeyError(f"Backend no soportado en la clave privada: {backend_name!r}.")

        raw_sk_format = data.get("mlkem_secret_format")
        if not isinstance(raw_sk_format, str):
            raise InvalidKeyError(
                f"Formato de clave privada ML-KEM no soportado: {raw_sk_format!r}."
            )
        try:
            sk_format = SecretKeyFormat(raw_sk_format)
        except ValueError as exc:
            raise InvalidKeyError(
                f"Formato de clave privada ML-KEM no soportado: {raw_sk_format!r}."
            ) from exc

        pub_data = data.get("public_key")
        if not isinstance(pub_data, dict):
            raise InvalidKeyError("El JSON de la clave privada no incluye el objeto 'public_key'.")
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
                f"Error de integridad en clave privada: "
                f"key_id {expected_id!r} != {priv.key_id_hex!r}."
            )
        return priv

    @classmethod
    def from_json(cls, payload: str) -> HybridPrivateKey:
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise InvalidKeyError(f"JSON inválido en archivo de clave privada: {exc}") from exc
        return cls.from_dict(parsed)

    @classmethod
    def load(cls, path: str | Path) -> HybridPrivateKey:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class HybridKeyPair:
    """Par de claves híbridas (pública y privada)."""

    public_key: HybridPublicKey
    private_key: HybridPrivateKey


@dataclass(frozen=True, slots=True)
class HybridEncapsulation:
    """Resultado de una encapsulación KEM híbrida."""

    x25519_ephemeral_public_key: bytes
    mlkem768_ciphertext: bytes
    shared_secret: bytes

    def __post_init__(self) -> None:
        _validate_x25519_bytes(self.x25519_ephemeral_public_key, "la clave pública efímera X25519")
        validate_mlkem768_ciphertext(self.mlkem768_ciphertext)
        if len(self.shared_secret) != HYBRID_SHARED_SECRET_BYTES:
            raise PQCError(
                f"Longitud inesperada del secreto compartido híbrido: {len(self.shared_secret)} B."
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
    """Combina los secretos ML-KEM-768 y X25519 con HKDF-SHA256 vinculado al contexto."""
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
    """Genera un nuevo par de claves híbridas X25519 + ML-KEM-768."""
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
    """Encapsula un secreto compartido híbrido de 32 bytes para ``recipient_public_key``."""
    active_backend = backend or get_default_backend()

    # 1. ECDH efímero clásico con X25519
    try:
        rcpt_x25519_pub = X25519PublicKey.from_public_bytes(recipient_public_key.x25519_public_key)
    except ValueError as exc:
        raise InvalidKeyError(f"Clave pública X25519 del receptor mal formada: {exc}") from exc

    ephemeral_x25519_sk = X25519PrivateKey.generate()
    ephemeral_x25519_pk = ephemeral_x25519_sk.public_key().public_bytes_raw()

    try:
        ss_x25519 = ephemeral_x25519_sk.exchange(rcpt_x25519_pub)
    except ValueError as exc:
        raise InvalidKeyError(
            f"El intercambio X25519 rechazó una clave pública de orden bajo: {exc}"
        ) from exc

    if hmac.compare_digest(ss_x25519, _ZERO_32):
        raise InvalidKeyError("X25519 generó un secreto compartido nulo (punto de orden bajo).")

    # 2. Encapsulación postcuántica con ML-KEM-768
    mlkem_res = active_backend.encapsulate(recipient_public_key.mlkem768_public_key)

    # 3. Combinador híbrido HKDF-SHA256 vinculado a toda la transcripción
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
    """Desencapsula el secreto compartido híbrido de 32 bytes usando ``recipient_private_key``.

    Si ``mlkem768_ciphertext`` tiene la longitud válida FIPS 203 (1,088 bytes) pero fue
    alterado, ML-KEM-768 aplica rechazo implícito y esta función devuelve un secreto de
    32 bytes determinista y no relacionado sin lanzar excepción.
    """
    _validate_x25519_bytes(x25519_ephemeral_public_key, "la clave pública efímera X25519")
    validate_mlkem768_ciphertext(mlkem768_ciphertext)

    active_backend = backend or _resolve_backend_for_private_key(recipient_private_key)

    # 1. ECDH clásico con X25519
    try:
        rcpt_x25519_sk = X25519PrivateKey.from_private_bytes(
            recipient_private_key.x25519_private_key
        )
        eph_x25519_pub = X25519PublicKey.from_public_bytes(x25519_ephemeral_public_key)
        ss_x25519 = rcpt_x25519_sk.exchange(eph_x25519_pub)
    except ValueError as exc:
        raise InvalidCiphertextError(f"Clave pública efímera X25519 inválida: {exc}") from exc

    if hmac.compare_digest(ss_x25519, _ZERO_32):
        raise InvalidCiphertextError("La clave efímera X25519 produjo un secreto compartido nulo.")

    # 2. Desencapsulación postcuántica ML-KEM-768 (conserva el rechazo implícito FIPS 203)
    ss_mlkem = active_backend.decapsulate(
        recipient_private_key.mlkem768_secret_key,
        mlkem768_ciphertext,
    )

    # 3. Combinador híbrido HKDF-SHA256 vinculado a la transcripción
    return _derive_hybrid_shared_secret(
        ss_mlkem=ss_mlkem,
        ss_x25519=ss_x25519,
        mlkem_ciphertext=mlkem768_ciphertext,
        x25519_ephemeral_pk=x25519_ephemeral_public_key,
        recipient_public_key=recipient_private_key.public_key,
        context=context,
    )


def _resolve_backend_for_private_key(private_key: HybridPrivateKey) -> MLKEM768Backend:
    """Selecciona un backend compatible con el formato de clave privada almacenado."""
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
