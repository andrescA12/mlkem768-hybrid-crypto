"""Pruebas que verifican el rechazo implícito de NIST FIPS 203 de extremo a extremo.

Según NIST FIPS 203 Sección 7.3 (ML-KEM.Decaps), cuando un ciphertext de longitud
válida (1,088 bytes) falla la re-encriptación de Fujisaki-Okamoto, ``decapsulate`` DEBE:
1. NO lanzar excepción (evita oráculos de texto cifrado elegido / IND-CCA2).
2. Devolver una clave pseudoaleatoria de 32 bytes determinista ``J(z || c)``.
3. Provocar que la verificación AEAD (AES-256-GCM) falle limpiamente dentro del sobre híbrido.
"""

from __future__ import annotations

import pytest

from pqc_hybrid.envelope import DecryptionError, decrypt_bytes, encrypt_bytes, inspect_envelope
from pqc_hybrid.hybrid import (
    generate_hybrid_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import (
    MLKEM768_SHARED_SECRET_BYTES,
    decapsulate,
    encapsulate,
    keygen,
)


def _flip_bit(data: bytes, byte_index: int, bit_mask: int = 0x01) -> bytes:
    mutable = bytearray(data)
    mutable[byte_index] ^= bit_mask
    return bytes(mutable)


@pytest.mark.parametrize("flip_index", [0, 1, 543, 1087])
def test_mlkem768_implicit_rejection_on_corrupted_ciphertext(flip_index: int) -> None:
    """Invertir cualquier bit en el ciphertext ML-KEM-768 dispara rechazo implícito determinista."""
    kp = keygen()
    encap = encapsulate(kp.public_key)

    tampered_ct = _flip_bit(encap.ciphertext, flip_index)

    # NO debe lanzar error; devuelve un secreto pseudoaleatorio de 32 B distinto al original
    rejected_ss_1 = decapsulate(kp.secret_key, tampered_ct)
    rejected_ss_2 = decapsulate(kp.secret_key, tampered_ct)

    assert len(rejected_ss_1) == MLKEM768_SHARED_SECRET_BYTES == 32
    assert rejected_ss_1 != encap.shared_secret
    # FIPS 203 exige determinismo J(z || c) para el mismo par (sk, c)
    assert rejected_ss_1 == rejected_ss_2


def test_mlkem768_implicit_rejection_distinct_for_distinct_corruptions() -> None:
    """Alteraciones distintas deben producir claves de rechazo implícito distintas."""
    kp = keygen()
    encap = encapsulate(kp.public_key)

    ct_a = _flip_bit(encap.ciphertext, 0, 0x01)
    ct_b = _flip_bit(encap.ciphertext, 0, 0x02)
    ct_c = _flip_bit(encap.ciphertext, 1087, 0x80)

    ss_a = decapsulate(kp.secret_key, ct_a)
    ss_b = decapsulate(kp.secret_key, ct_b)
    ss_c = decapsulate(kp.secret_key, ct_c)

    assert len({encap.shared_secret, ss_a, ss_b, ss_c}) == 4


def test_mlkem768_implicit_rejection_with_wrong_secret_key() -> None:
    """Desencapsular con otra clave privada devuelve un secreto distinto de 32 B sin fallar."""
    alice = keygen()
    bob = keygen()
    encap = encapsulate(alice.public_key)

    bob_ss = decapsulate(bob.secret_key, encap.ciphertext)
    assert len(bob_ss) == 32
    assert bob_ss != encap.shared_secret


def test_hybrid_kem_preserves_implicit_rejection_without_oracle() -> None:
    """Alterar el ciphertext ML-KEM-768 en el KEM híbrido deriva silenciosamente otra clave."""
    kp = generate_hybrid_keypair()
    encap = hybrid_encapsulate(kp.public_key)

    tampered_mlkem_ct = _flip_bit(encap.mlkem768_ciphertext, 512)

    ss_bad_1 = hybrid_decapsulate(
        kp.private_key,
        x25519_ephemeral_public_key=encap.x25519_ephemeral_public_key,
        mlkem768_ciphertext=tampered_mlkem_ct,
    )
    ss_bad_2 = hybrid_decapsulate(
        kp.private_key,
        x25519_ephemeral_public_key=encap.x25519_ephemeral_public_key,
        mlkem768_ciphertext=tampered_mlkem_ct,
    )

    assert len(ss_bad_1) == 32
    assert ss_bad_1 != encap.shared_secret
    assert ss_bad_1 == ss_bad_2


def test_envelope_aead_rejects_after_mlkem_implicit_rejection() -> None:
    """Invertir 1 bit en el ciphertext ML-KEM-768 del sobre debe fallar la verificación GCM."""
    kp = generate_hybrid_keypair()
    plaintext = b"Liquidacion financiera confidencial"
    envelope = encrypt_bytes(plaintext, kp.public_key, aad=b"tx=9981")

    header = inspect_envelope(envelope)
    # Ubica el ciphertext ML-KEM-768 dentro del sobre binario e invierte 1 bit
    mlkem_offset = envelope.index(header.mlkem768_ciphertext)
    tampered_envelope = _flip_bit(envelope, mlkem_offset + 100)

    with pytest.raises(DecryptionError):
        decrypt_bytes(tampered_envelope, kp.private_key)
