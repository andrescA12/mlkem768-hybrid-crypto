"""Pruebas extremo a extremo del KEM híbrido, sobre PQCH v1, detección de manipulación y CLI.

Todas las pruebas ejecutan criptografía real (X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from pqc_hybrid.cli import main as cli_main
from pqc_hybrid.envelope import (
    DecryptionError,
    EnvelopeFormatError,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
    inspect_envelope,
)
from pqc_hybrid.hybrid import (
    HybridPrivateKey,
    HybridPublicKey,
    generate_hybrid_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import InvalidKeyError


def _flip_byte(data: bytes, index: int) -> bytes:
    buf = bytearray(data)
    buf[index] ^= 0xFF
    return bytes(buf)


def test_hybrid_kem_roundtrip_and_context_binding() -> None:
    kp = generate_hybrid_keypair()
    ctx = b"contexto-sesion-2026"

    encap = hybrid_encapsulate(kp.public_key, context=ctx)
    recovered = hybrid_decapsulate(
        kp.private_key,
        x25519_ephemeral_public_key=encap.x25519_ephemeral_public_key,
        mlkem768_ciphertext=encap.mlkem768_ciphertext,
        context=ctx,
    )
    assert recovered == encap.shared_secret

    # Un contexto distinto debe derivar una clave completamente diferente
    wrong_ctx_ss = hybrid_decapsulate(
        kp.private_key,
        x25519_ephemeral_public_key=encap.x25519_ephemeral_public_key,
        mlkem768_ciphertext=encap.mlkem768_ciphertext,
        context=b"otro-contexto",
    )
    assert wrong_ctx_ss != encap.shared_secret


def test_key_serialization_roundtrip(tmp_path: Path) -> None:
    kp = generate_hybrid_keypair()
    pub_path = tmp_path / "alice.pub.json"
    priv_path = tmp_path / "alice.key.json"

    kp.public_key.save(pub_path)
    kp.private_key.save(priv_path)

    loaded_pub = HybridPublicKey.load(pub_path)
    loaded_priv = HybridPrivateKey.load(priv_path)

    assert loaded_pub == kp.public_key
    assert loaded_priv == kp.private_key
    assert loaded_pub.key_id_hex == loaded_priv.key_id_hex

    # Cifra con la clave pública cargada y descifra con la clave privada cargada
    msg = b"Verificacion de ida y vuelta con claves serializadas"
    env = encrypt_bytes(msg, loaded_pub)
    assert decrypt_bytes(env, loaded_priv) == msg


def test_public_key_integrity_check_detects_key_id_mismatch() -> None:
    kp = generate_hybrid_keypair()
    doc = kp.public_key.to_dict()
    doc["key_id"] = "00" * 8
    with pytest.raises(InvalidKeyError):
        HybridPublicKey.from_dict(doc)


@pytest.mark.parametrize(
    ("plaintext", "aad"),
    [
        (b"", b""),
        (b"Hola mundo postcuantico!", b""),
        (
            b"Historia clinica confidencial \xc3\xb1 \xf0\x9f\x94\x90",
            b"id_registro=88421;nivel=PHI",
        ),
        (os.urandom(64 * 1024), b"binario-64k"),
        (os.urandom(1024 * 1024), b"binario-1mb"),
    ],
)
def test_envelope_roundtrip_various_payloads_and_aad(plaintext: bytes, aad: bytes) -> None:
    kp = generate_hybrid_keypair()
    env = encrypt_bytes(plaintext, kp.public_key, aad=aad)

    header = inspect_envelope(env)
    assert header.version == 1
    assert header.key_id == kp.public_key.key_id
    assert header.aad == aad
    assert header.ciphertext_size == len(plaintext)

    recovered = decrypt_bytes(env, kp.private_key, expected_aad=aad)
    assert recovered == plaintext


def test_envelope_nondeterministic_ciphertexts() -> None:
    """Cifrar el mismo texto dos veces produce claves efímeras, nonces y sobres únicos."""
    kp = generate_hybrid_keypair()
    pt = b"texto plano identico"
    env1 = encrypt_bytes(pt, kp.public_key)
    env2 = encrypt_bytes(pt, kp.public_key)

    assert env1 != env2
    h1 = inspect_envelope(env1)
    h2 = inspect_envelope(env2)
    assert h1.nonce != h2.nonce
    assert h1.x25519_ephemeral_pk != h2.x25519_ephemeral_pk
    assert h1.mlkem768_ciphertext != h2.mlkem768_ciphertext


def test_envelope_tamper_detection_across_every_field() -> None:
    """Alterar CUALQUIER campo del sobre binario debe ser rechazado."""
    kp = generate_hybrid_keypair()
    aad = b"entorno=prod;servicio=boveda"
    pt = b"Datos altamente confidenciales" * 4
    env = encrypt_bytes(pt, kp.public_key, aad=aad)
    header = inspect_envelope(env)

    # 1. Magic (0..3), Version (4), Suite (5), Flags (6), ML-KEM len (47..48) -> EnvelopeFormatError
    for idx in (0, 4, 5, 6, 47):
        with pytest.raises(EnvelopeFormatError):
            decrypt_bytes(_flip_byte(env, idx), kp.private_key)

    # 2. Key ID (7..14) -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, 7), kp.private_key)

    # 3. Clave pública efímera X25519 (15..46) -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, 20), kp.private_key)

    # 4. Ciphertext ML-KEM-768 (49..1136) -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, 49 + 250), kp.private_key)

    # 5. Nonce (1137..1148) -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, 1137), kp.private_key)

    # 6. Byte en AAD -> DecryptionError
    aad_start = header.header_size - len(aad)
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, aad_start), kp.private_key)

    # 7. Byte en el cuerpo cifrado -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, header.header_size + 5), kp.private_key)

    # 8. Etiqueta de autenticación GCM (últimos 16 bytes) -> DecryptionError
    with pytest.raises(DecryptionError):
        decrypt_bytes(_flip_byte(env, len(env) - 1), kp.private_key)


def test_wrong_recipient_key_and_expected_aad_mismatch() -> None:
    alice = generate_hybrid_keypair()
    bob = generate_hybrid_keypair()
    env = encrypt_bytes(b"Solo para Alice", alice.public_key, aad=b"alcance=alice")

    with pytest.raises(DecryptionError):
        decrypt_bytes(env, bob.private_key)

    with pytest.raises(DecryptionError):
        decrypt_bytes(env, alice.private_key, expected_aad=b"alcance=bob")


def test_truncated_envelope_raises_format_error() -> None:
    with pytest.raises(EnvelopeFormatError):
        inspect_envelope(b"PQCH\x01\x01\x00corto")


def test_file_encrypt_decrypt_roundtrip(tmp_path: Path) -> None:
    kp = generate_hybrid_keypair()
    src = tmp_path / "reporte.bin"
    enc = tmp_path / "reporte.bin.pqch"
    dec = tmp_path / "reporte.descifrado.bin"

    original = os.urandom(32_768)
    src.write_bytes(original)

    header = encrypt_file(src, enc, kp.public_key, aad=b"archivo=reporte.bin")
    assert header.ciphertext_size == len(original)

    written = decrypt_file(enc, dec, kp.private_key, expected_aad=b"archivo=reporte.bin")
    assert written == len(original)
    assert dec.read_bytes() == original


def test_cli_end_to_end_workflow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Ejercita los 5 subcomandos de la CLI: keygen, encrypt, inspect, decrypt y benchmark."""
    keys_dir = tmp_path / "keys"
    plaintext_file = tmp_path / "secreto.txt"
    envelope_file = tmp_path / "secreto.txt.pqch"
    recovered_file = tmp_path / "recuperado.txt"

    plaintext_content = "Carga util PQC Zero-Trust: ML-KEM-768 + X25519 + AES-256-GCM\n"
    plaintext_file.write_text(plaintext_content, encoding="utf-8")

    # 1. keygen
    rc = cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "alice", "--json"])
    assert rc == 0
    keygen_out = json.loads(capsys.readouterr().out)
    pub_path = Path(keygen_out["public_key_path"])
    priv_path = Path(keygen_out["private_key_path"])
    assert pub_path.exists()
    assert priv_path.exists()
    assert keygen_out["sizes_bytes"]["mlkem768_public_key"] == 1184

    # 2. encrypt
    rc = cli_main(
        [
            "encrypt",
            "--pub",
            str(pub_path),
            "--in",
            str(plaintext_file),
            "--out",
            str(envelope_file),
            "--aad",
            "clasificacion=secreto",
            "--json",
        ]
    )
    assert rc == 0
    enc_out = json.loads(capsys.readouterr().out)
    assert enc_out["envelope"]["key_id"] == keygen_out["key_id"]

    # 3. inspect
    rc = cli_main(["inspect", "--in", str(envelope_file), "--json"])
    assert rc == 0
    inspect_out = json.loads(capsys.readouterr().out)
    assert inspect_out["magic"] == "PQCH"
    assert inspect_out["version"] == 1
    assert inspect_out["mlkem768_ciphertext_bytes"] == 1088
    assert inspect_out["aad_utf8_preview"] == "clasificacion=secreto"

    # 4. decrypt
    rc = cli_main(
        [
            "decrypt",
            "--key",
            str(priv_path),
            "--in",
            str(envelope_file),
            "--out",
            str(recovered_file),
            "--expected-aad",
            "clasificacion=secreto",
            "--json",
        ]
    )
    assert rc == 0
    dec_out = json.loads(capsys.readouterr().out)
    assert dec_out["verified"] is True
    assert recovered_file.read_text(encoding="utf-8") == plaintext_content

    # 5. decrypt sobre archivo alterado debe fallar limpiamente con código 1
    tampered = tmp_path / "alterado.pqch"
    raw = bytearray(envelope_file.read_bytes())
    raw[-1] ^= 0x01
    tampered.write_bytes(bytes(raw))
    rc = cli_main(
        [
            "decrypt",
            "--key",
            str(priv_path),
            "--in",
            str(tampered),
            "--out",
            str(tmp_path / "no_debe_crearse.txt"),
        ]
    )
    assert rc == 1
    assert "error:" in capsys.readouterr().err

    # 6. benchmark
    rc = cli_main(["benchmark", "--iterations", "5", "--payload-bytes", "512", "--json"])
    assert rc == 0
    bench_out = json.loads(capsys.readouterr().out)
    assert bench_out["iterations"] == 5
    assert "hybrid_encaps" in bench_out["benchmarks"]
    assert "envelope_encrypt" in bench_out["benchmarks"]
