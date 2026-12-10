"""Cifrado por sobre (envelope encryption) híbrido versionado con AES-256-GCM.

Formato binario de transmisión (``PQCH`` v1, enteros en big-endian):

    magic (4 B) | version (1 B) | suite_id (1 B) | flags (1 B) | key_id (8 B)
    x25519_ephemeral_pk (32 B) | mlkem_ct_len (2 B) | mlkem_ciphertext (1088 B)
    nonce (12 B) | aad_len (4 B) | aad (N B) | ciphertext + gcm_tag (|P| + 16 B)

Overhead fijo (cuando AAD está vacío): 1,169 bytes (1,153 B de encabezado + 16 B de tag GCM).

Invariantes de seguridad:
- **Todo el encabezado serializado** (desde ``magic`` hasta ``aad``) se autentica como
  datos asociados (AAD) en AES-256-GCM. Alterar un solo bit en cualquier campo del
  encabezado, texto cifrado o etiqueta provoca un fallo limpio en la verificación.
- Se genera un nonce CSPRNG único de 96 bits (``os.urandom(12)``) por cada sobre.
- La clave de cifrado de datos (DEK) de AES-256-GCM se deriva con separación de dominio
  mediante ``HKDF-SHA256(ikm=shared_secret, salt=nonce, info=DEK_INFO)``.
"""

from __future__ import annotations

import hmac
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pqc_hybrid.hybrid import (
    KEY_ID_BYTES,
    X25519_KEY_BYTES,
    HybridPrivateKey,
    HybridPublicKey,
    hybrid_decapsulate,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import (
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768Backend,
    PQCError,
)

ENVELOPE_MAGIC: bytes = b"PQCH"
ENVELOPE_VERSION_V1: int = 1
SUITE_ID_X25519_MLKEM768_AES256GCM: int = 1
SUITE_NAMES: dict[int, str] = {
    SUITE_ID_X25519_MLKEM768_AES256GCM: "X25519+ML-KEM-768+HKDF-SHA256+AES-256-GCM",
}

AES_GCM_KEY_BYTES: int = 32
AES_GCM_NONCE_BYTES: int = 12
AES_GCM_TAG_BYTES: int = 16
MAX_AAD_BYTES: int = 64 * 1024  # Límite de 64 KiB para prevenir DoS por metadatos

# Distribución del prefijo:
# magic(4) + version(1) + suite_id(1) + flags(1) + key_id(8) + x25519_eph_pk(32) + mlkem_len(2)
_PREFIX_STRUCT = struct.Struct("!4sBBB8s32sH")
# Campos posteriores al ciphertext ML-KEM: nonce(12) + aad_len(4)
_NONCE_AAD_LEN_STRUCT = struct.Struct("!12sI")

FIXED_HEADER_BYTES: int = (
    _PREFIX_STRUCT.size + MLKEM768_CIPHERTEXT_BYTES + _NONCE_AAD_LEN_STRUCT.size
)  # 49 + 1088 + 16 = 1,153 bytes
FIXED_OVERHEAD_BYTES: int = FIXED_HEADER_BYTES + AES_GCM_TAG_BYTES  # 1,169 bytes

_DEK_HKDF_INFO: bytes = b"pqc-hybrid-v1:envelope:aes-256-gcm-dek"
_KEM_CONTEXT_PREFIX: bytes = b"pqc-hybrid-v1:envelope:kem-ctx:"


class EnvelopeFormatError(PQCError):
    """Se lanza cuando el sobre binario tiene firma, versión, suite o estructura inválida."""


class DecryptionError(PQCError):
    """Se lanza cuando falla el descifrado o la verificación de autenticidad AEAD."""


@dataclass(frozen=True, slots=True)
class EnvelopeHeader:
    """Metadatos y campos del encabezado extraídos de un sobre binario ``PQCH``."""

    magic: bytes
    version: int
    suite_id: int
    suite_name: str
    flags: int
    key_id: bytes
    x25519_ephemeral_pk: bytes
    mlkem768_ciphertext: bytes
    nonce: bytes
    aad: bytes
    header_size: int
    ciphertext_size: int
    tag_size: int
    total_size: int

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()

    @property
    def overhead_bytes(self) -> int:
        return self.header_size + self.tag_size

    def to_summary_dict(self) -> dict[str, Any]:
        """Devuelve un resumen serializable en JSON para ``pqc-hybrid inspect``."""
        return {
            "magic": self.magic.decode("ascii"),
            "version": self.version,
            "suite_id": self.suite_id,
            "suite": self.suite_name,
            "flags": self.flags,
            "key_id": self.key_id_hex,
            "x25519_ephemeral_pk_bytes": len(self.x25519_ephemeral_pk),
            "mlkem768_ciphertext_bytes": len(self.mlkem768_ciphertext),
            "nonce_bytes": len(self.nonce),
            "nonce_hex": self.nonce.hex(),
            "aad_bytes": len(self.aad),
            "aad_utf8_preview": self.aad.decode("utf-8", errors="replace") if self.aad else "",
            "header_bytes": self.header_size,
            "plaintext_bytes": self.ciphertext_size,
            "aead_tag_bytes": self.tag_size,
            "overhead_bytes": self.overhead_bytes,
            "total_bytes": self.total_size,
        }


def _derive_aes_dek(shared_secret: bytes, nonce: bytes) -> bytes:
    """Deriva una clave de datos AES-256-GCM vinculada al nonce único del sobre."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_GCM_KEY_BYTES,
        salt=nonce,
        info=_DEK_HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def _build_kem_context(version: int, suite_id: int, flags: int, key_id: bytes) -> bytes:
    """Vincula los parámetros del encabezado al contexto del combinador KEM híbrido."""
    return _KEM_CONTEXT_PREFIX + bytes((version, suite_id, flags)) + key_id


def _parse_envelope(envelope: bytes) -> tuple[EnvelopeHeader, bytes, bytes]:
    """Analiza ``envelope`` en ``(header, raw_header_bytes, ciphertext_and_tag)``."""
    if not isinstance(envelope, bytes):
        raise EnvelopeFormatError("El sobre debe ser de tipo bytes.")

    total_len = len(envelope)
    if total_len < FIXED_OVERHEAD_BYTES:
        raise EnvelopeFormatError(
            f"Sobre truncado: el tamaño mínimo es {FIXED_OVERHEAD_BYTES} bytes, "
            f"se recibieron {total_len}."
        )

    magic, version, suite_id, flags, key_id, x25519_eph_pk, mlkem_ct_len = (
        _PREFIX_STRUCT.unpack_from(envelope, 0)
    )

    if magic != ENVELOPE_MAGIC:
        raise EnvelopeFormatError(
            f"Firma mágica inválida en el sobre: se esperaba {ENVELOPE_MAGIC!r}, "
            f"se recibió {magic!r}."
        )
    if version != ENVELOPE_VERSION_V1:
        raise EnvelopeFormatError(f"Versión de sobre no soportada: {version}.")
    if suite_id not in SUITE_NAMES:
        raise EnvelopeFormatError(f"Identificador de suite no soportado: {suite_id}.")
    if flags != 0:
        raise EnvelopeFormatError(f"Banderas de sobre no soportadas: 0x{flags:02x}.")
    if mlkem_ct_len != MLKEM768_CIPHERTEXT_BYTES:
        raise EnvelopeFormatError(
            f"Longitud inválida de ciphertext ML-KEM-768 en encabezado: "
            f"se esperaban {MLKEM768_CIPHERTEXT_BYTES}, se recibieron {mlkem_ct_len}."
        )

    offset = _PREFIX_STRUCT.size
    mlkem_ct = envelope[offset : offset + mlkem_ct_len]
    offset += mlkem_ct_len

    nonce, aad_len = _NONCE_AAD_LEN_STRUCT.unpack_from(envelope, offset)
    offset += _NONCE_AAD_LEN_STRUCT.size

    if aad_len > MAX_AAD_BYTES:
        raise EnvelopeFormatError(
            f"La longitud del AAD ({aad_len} B) excede el máximo permitido ({MAX_AAD_BYTES} B)."
        )

    header_end = offset + aad_len
    if total_len < header_end + AES_GCM_TAG_BYTES:
        raise EnvelopeFormatError(
            f"Carga útil truncada en el sobre: el encabezado termina en {header_end} bytes, "
            f"pero el tamaño total es {total_len} bytes."
        )

    aad = envelope[offset:header_end]
    raw_header = envelope[:header_end]
    ciphertext_and_tag = envelope[header_end:]
    ciphertext_size = len(ciphertext_and_tag) - AES_GCM_TAG_BYTES

    header = EnvelopeHeader(
        magic=magic,
        version=version,
        suite_id=suite_id,
        suite_name=SUITE_NAMES[suite_id],
        flags=flags,
        key_id=key_id,
        x25519_ephemeral_pk=x25519_eph_pk,
        mlkem768_ciphertext=mlkem_ct,
        nonce=nonce,
        aad=aad,
        header_size=header_end,
        ciphertext_size=ciphertext_size,
        tag_size=AES_GCM_TAG_BYTES,
        total_size=total_len,
    )
    return header, raw_header, ciphertext_and_tag


def inspect_envelope(envelope: bytes) -> EnvelopeHeader:
    """Extrae y valida los metadatos del sobre sin necesidad de tener la clave privada."""
    header, _, _ = _parse_envelope(envelope)
    return header


def encrypt_bytes(
    plaintext: bytes,
    recipient_public_key: HybridPublicKey,
    *,
    aad: bytes = b"",
    backend: MLKEM768Backend | None = None,
) -> bytes:
    """Cifra ``plaintext`` en un sobre binario versionado ``PQCH`` v1.

    Args:
        plaintext: Bytes arbitrarios a cifrar (soporta incluso ``b""``).
        recipient_public_key: Clave pública híbrida X25519 + ML-KEM-768 del receptor.
        aad: Metadatos autenticados opcionales incrustados en el encabezado del sobre.
        backend: Backend ML-KEM-768 explícito opcional.
    """
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext debe ser de tipo bytes.")
    if not isinstance(aad, bytes):
        raise TypeError("aad debe ser de tipo bytes.")
    if len(aad) > MAX_AAD_BYTES:
        raise EnvelopeFormatError(
            f"La longitud del AAD ({len(aad)} B) excede el máximo permitido ({MAX_AAD_BYTES} B)."
        )

    flags = 0
    key_id = recipient_public_key.key_id
    if len(key_id) != KEY_ID_BYTES:
        raise PQCError("Longitud inválida de key_id del receptor.")

    kem_context = _build_kem_context(
        ENVELOPE_VERSION_V1,
        SUITE_ID_X25519_MLKEM768_AES256GCM,
        flags,
        key_id,
    )
    encap = hybrid_encapsulate(
        recipient_public_key,
        context=kem_context,
        backend=backend,
    )

    nonce = os.urandom(AES_GCM_NONCE_BYTES)
    dek = _derive_aes_dek(encap.shared_secret, nonce)

    header = b"".join(
        (
            _PREFIX_STRUCT.pack(
                ENVELOPE_MAGIC,
                ENVELOPE_VERSION_V1,
                SUITE_ID_X25519_MLKEM768_AES256GCM,
                flags,
                key_id,
                encap.x25519_ephemeral_public_key,
                len(encap.mlkem768_ciphertext),
            ),
            encap.mlkem768_ciphertext,
            _NONCE_AAD_LEN_STRUCT.pack(nonce, len(aad)),
            aad,
        )
    )

    aesgcm = AESGCM(dek)
    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, associated_data=header)
    return header + ciphertext_and_tag


def decrypt_bytes(
    envelope: bytes,
    recipient_private_key: HybridPrivateKey,
    *,
    expected_aad: bytes | None = None,
    backend: MLKEM768Backend | None = None,
) -> bytes:
    """Verifica la autenticidad y descifra un sobre binario ``PQCH`` v1.

    Raises:
        EnvelopeFormatError: Si la estructura, firma mágica, versión o suite es inválida.
        DecryptionError: Si ``key_id`` o ``expected_aad`` no coinciden, o si falla la
            etiqueta AEAD (incluido tras el rechazo implícito de ML-KEM-768).
    """
    header, raw_header, ciphertext_and_tag = _parse_envelope(envelope)

    if expected_aad is not None and not hmac.compare_digest(header.aad, expected_aad):
        raise DecryptionError("El AAD del sobre no coincide con el expected_aad esperado.")

    if not hmac.compare_digest(header.key_id, recipient_private_key.key_id):
        raise DecryptionError(
            f"El key_id del sobre ({header.key_id_hex}) no coincide con "
            f"la clave privada ({recipient_private_key.key_id_hex})."
        )

    kem_context = _build_kem_context(
        header.version,
        header.suite_id,
        header.flags,
        header.key_id,
    )
    try:
        shared_secret = hybrid_decapsulate(
            recipient_private_key,
            x25519_ephemeral_public_key=header.x25519_ephemeral_pk,
            mlkem768_ciphertext=header.mlkem768_ciphertext,
            context=kem_context,
            backend=backend,
        )
    except PQCError as exc:
        raise DecryptionError("Falló la desencapsulación híbrida de la clave.") from exc

    dek = _derive_aes_dek(shared_secret, header.nonce)
    aesgcm = AESGCM(dek)
    try:
        return aesgcm.decrypt(header.nonce, ciphertext_and_tag, associated_data=raw_header)
    except InvalidTag as exc:
        raise DecryptionError(
            "Falló la autenticación AEAD: el sobre está corrupto, alterado "
            "o la clave no corresponde."
        ) from exc


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    recipient_public_key: HybridPublicKey,
    *,
    aad: bytes = b"",
    backend: MLKEM768Backend | None = None,
) -> EnvelopeHeader:
    """Cifra un archivo en disco dentro de un sobre ``PQCH`` v1 y devuelve su encabezado."""
    plaintext = Path(input_path).read_bytes()
    envelope = encrypt_bytes(plaintext, recipient_public_key, aad=aad, backend=backend)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(envelope)
    return inspect_envelope(envelope)


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    recipient_private_key: HybridPrivateKey,
    *,
    expected_aad: bytes | None = None,
    backend: MLKEM768Backend | None = None,
) -> int:
    """Descifra un sobre ``PQCH`` v1 en ``output_path`` y devuelve los bytes recuperados."""
    envelope = Path(input_path).read_bytes()
    plaintext = decrypt_bytes(
        envelope,
        recipient_private_key,
        expected_aad=expected_aad,
        backend=backend,
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(plaintext)
    return len(plaintext)


__all__ = [
    "AES_GCM_KEY_BYTES",
    "AES_GCM_NONCE_BYTES",
    "AES_GCM_TAG_BYTES",
    "ENVELOPE_MAGIC",
    "ENVELOPE_VERSION_V1",
    "FIXED_HEADER_BYTES",
    "FIXED_OVERHEAD_BYTES",
    "MAX_AAD_BYTES",
    "SUITE_ID_X25519_MLKEM768_AES256GCM",
    "SUITE_NAMES",
    "X25519_KEY_BYTES",
    "DecryptionError",
    "EnvelopeFormatError",
    "EnvelopeHeader",
    "decrypt_bytes",
    "decrypt_file",
    "encrypt_bytes",
    "encrypt_file",
    "inspect_envelope",
]
