"""Pruebas que validan tamaños exactos de NIST FIPS 203 (Tabla 2) y límites de entrada.

Todas las pruebas ejecutan primitivas reales de ML-KEM-768 y X25519 (sin mocks).
"""

from __future__ import annotations

import pytest

from pqc_hybrid.envelope import (
    AES_GCM_NONCE_BYTES,
    AES_GCM_TAG_BYTES,
    FIXED_HEADER_BYTES,
    FIXED_OVERHEAD_BYTES,
    encrypt_bytes,
    inspect_envelope,
)
from pqc_hybrid.hybrid import (
    HYBRID_SHARED_SECRET_BYTES,
    KEY_ID_BYTES,
    X25519_KEY_BYTES,
    generate_hybrid_keypair,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import (
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_EXPANDED_SECRET_KEY_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    MLKEM768_SEED_BYTES,
    MLKEM768_SHARED_SECRET_BYTES,
    CryptographyMLKEM768Backend,
    InvalidCiphertextError,
    InvalidKeyError,
    SecretKeyFormat,
    decapsulate,
    encapsulate,
    get_default_backend,
    keygen,
)


def test_fips203_mlkem768_exact_parameter_sizes() -> None:
    """Verifica tamaños oficiales de ek, ciphertext, clave privada y secreto compartido."""
    backend = get_default_backend()
    kp = keygen(backend=backend)

    # NIST FIPS 203 Tabla 2: ML-KEM-768
    assert len(kp.public_key) == MLKEM768_PUBLIC_KEY_BYTES == 1184

    if backend.secret_key_format is SecretKeyFormat.SEED:
        assert len(kp.secret_key) == MLKEM768_SEED_BYTES == 64
    else:
        assert len(kp.secret_key) == MLKEM768_EXPANDED_SECRET_KEY_BYTES == 2400

    encap = encapsulate(kp.public_key, backend=backend)
    assert len(encap.ciphertext) == MLKEM768_CIPHERTEXT_BYTES == 1088
    assert len(encap.shared_secret) == MLKEM768_SHARED_SECRET_BYTES == 32

    recovered = decapsulate(kp.secret_key, encap.ciphertext, backend=backend)
    assert len(recovered) == MLKEM768_SHARED_SECRET_BYTES == 32
    assert recovered == encap.shared_secret


def test_cryptography_seed_deterministic_public_key_expansion() -> None:
    """Verifica que la semilla FIPS 203 de 64 B reproduce de forma determinista ek (1,184 B)."""
    backend = get_default_backend()
    if not isinstance(backend, CryptographyMLKEM768Backend):
        pytest.skip("La prueba de expansión de semilla aplica al backend nativo cryptography.")

    kp = backend.keygen()
    rebuilt_pub = backend.public_key_from_seed(kp.secret_key)
    assert len(rebuilt_pub) == 1184
    assert rebuilt_pub == kp.public_key


def test_hybrid_and_envelope_exact_wire_sizes() -> None:
    """Verifica tamaños de claves híbridas y overhead exacto del sobre PQCH v1."""
    kp = generate_hybrid_keypair()
    assert len(kp.public_key.x25519_public_key) == X25519_KEY_BYTES == 32
    assert len(kp.public_key.mlkem768_public_key) == 1184
    assert len(kp.public_key.key_id) == KEY_ID_BYTES == 8

    encap = hybrid_encapsulate(kp.public_key)
    assert len(encap.x25519_ephemeral_public_key) == 32
    assert len(encap.mlkem768_ciphertext) == 1088
    assert len(encap.shared_secret) == HYBRID_SHARED_SECRET_BYTES == 32

    # Un sobre con texto plano y AAD vacíos tiene overhead fijo exacto = 1,169 B
    empty_env = encrypt_bytes(b"", kp.public_key)
    assert len(empty_env) == FIXED_OVERHEAD_BYTES == 1169
    header = inspect_envelope(empty_env)
    assert header.header_size == FIXED_HEADER_BYTES == 1153
    assert header.tag_size == AES_GCM_TAG_BYTES == 16
    assert len(header.nonce) == AES_GCM_NONCE_BYTES == 12
    assert header.ciphertext_size == 0

    # Con carga útil y AAD, el tamaño crece linealmente en len(payload) + len(aad)
    payload = b"listo-para-era-postcuantica"
    aad = b"cliente=acme;doc=42"
    env = encrypt_bytes(payload, kp.public_key, aad=aad)
    assert len(env) == FIXED_OVERHEAD_BYTES + len(payload) + len(aad)


@pytest.mark.parametrize("bad_len", [0, 32, 1183, 1185, 2048])
def test_reject_invalid_mlkem768_public_key_lengths(bad_len: int) -> None:
    with pytest.raises(InvalidKeyError):
        encapsulate(b"\x01" * bad_len)


@pytest.mark.parametrize("bad_len", [0, 32, 1087, 1089, 2048])
def test_reject_invalid_mlkem768_ciphertext_lengths(bad_len: int) -> None:
    kp = keygen()
    with pytest.raises(InvalidCiphertextError):
        decapsulate(kp.secret_key, b"\x02" * bad_len)


@pytest.mark.parametrize("bad_len", [0, 31, 63, 65, 2399, 2401])
def test_reject_invalid_mlkem768_secret_key_lengths(bad_len: int) -> None:
    kp = keygen()
    encap = encapsulate(kp.public_key)
    with pytest.raises(InvalidKeyError):
        decapsulate(b"\x03" * bad_len, encap.ciphertext)
