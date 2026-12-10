"""Interfaz de línea de comandos para ``mlkem768-hybrid-crypto`` (comando: ``pqc-hybrid``).

Subcomandos disponibles:
    - ``keygen``: Genera un par de claves híbridas X25519 + ML-KEM-768.
    - ``encrypt``: Cifra un archivo en un sobre binario versionado ``PQCH`` v1.
    - ``decrypt``: Verifica autenticidad y descifra un sobre binario ``PQCH`` v1.
    - ``inspect``: Muestra los metadatos del encabezado sin necesitar la clave privada.
    - ``benchmark``: Ejecuta micro-benchmarks criptográficos reales en este equipo.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from pqc_hybrid import __version__
from pqc_hybrid.envelope import (
    FIXED_OVERHEAD_BYTES,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
    inspect_envelope,
)
from pqc_hybrid.hybrid import (
    HYBRID_SUITE_NAME,
    X25519_KEY_BYTES,
    HybridPrivateKey,
    HybridPublicKey,
    generate_hybrid_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import (
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    PQCError,
    get_default_backend,
)


def _time_operation(fn: Callable[[], Any], iterations: int) -> dict[str, float]:
    """Mide estadísticas de latencia (ms) y rendimiento (ops/s) de una operación real."""
    # Ejecución de calentamiento (warm-up)
    fn()
    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        samples_ms.append(elapsed_ms)

    samples_sorted = sorted(samples_ms)
    mean_ms = statistics.fmean(samples_sorted)
    median_ms = statistics.median(samples_sorted)
    p95_idx = min(len(samples_sorted) - 1, round(0.95 * (len(samples_sorted) - 1)))
    p95_ms = samples_sorted[p95_idx]
    ops_per_sec = 1000.0 / mean_ms if mean_ms > 0 else 0.0
    return {
        "mean_ms": round(mean_ms, 4),
        "median_ms": round(median_ms, 4),
        "p95_ms": round(p95_ms, 4),
        "ops_per_sec": round(ops_per_sec, 1),
    }


def _cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    pub_path = out_dir / f"{args.name}.pub.json"
    priv_path = out_dir / f"{args.name}.key.json"

    if not args.force:
        for existing in (pub_path, priv_path):
            if existing.exists():
                raise FileExistsError(
                    f"No se sobrescribirá el archivo de clave existente: {existing} "
                    "(usa --force para sobrescribir)."
                )

    backend = get_default_backend()
    kp = generate_hybrid_keypair(backend=backend)
    kp.public_key.save(pub_path)
    kp.private_key.save(priv_path)

    result = {
        "suite": HYBRID_SUITE_NAME,
        "backend": backend.name,
        "backend_description": backend.description,
        "production_grade_backend": backend.is_production_grade,
        "key_id": kp.public_key.key_id_hex,
        "fingerprint_sha256": kp.public_key.fingerprint,
        "public_key_path": str(pub_path),
        "private_key_path": str(priv_path),
        "sizes_bytes": {
            "x25519_public_key": X25519_KEY_BYTES,
            "mlkem768_public_key": MLKEM768_PUBLIC_KEY_BYTES,
            "mlkem768_secret_key": backend.secret_key_bytes,
            "mlkem768_secret_format": backend.secret_key_format.value,
        },
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Par de claves híbridas X25519 + ML-KEM-768 generado correctamente")
        print(f"  Backend:        {backend.description}")
        print(f"  Suite:          {HYBRID_SUITE_NAME}")
        print(f"  Key ID:         {kp.public_key.key_id_hex}")
        print(f"  Huella SHA-256: {kp.public_key.fingerprint}")
        print(f"  Clave pública:  {pub_path}")
        print(f"  Clave privada:  {priv_path}")
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    pub_key = HybridPublicKey.load(args.pub)
    aad_bytes = args.aad.encode("utf-8") if args.aad else b""
    header = encrypt_file(args.input_path, args.output_path, pub_key, aad=aad_bytes)

    result = {
        "input_path": str(args.input_path),
        "output_path": str(args.output_path),
        "envelope": header.to_summary_dict(),
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Archivo cifrado: {args.input_path} -> {args.output_path}")
        print(f"  Suite:          {header.suite_name}")
        print(f"  Key ID:         {header.key_id_hex}")
        print(f"  Texto plano:    {header.ciphertext_size:,} bytes")
        print(f"  Overhead:       {header.overhead_bytes:,} bytes (encabezado + 16 B tag GCM)")
        print(f"  Tamaño total:   {header.total_size:,} bytes")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    priv_key = HybridPrivateKey.load(args.key)
    expected_aad = args.expected_aad.encode("utf-8") if args.expected_aad is not None else None
    plaintext_len = decrypt_file(
        args.input_path,
        args.output_path,
        priv_key,
        expected_aad=expected_aad,
    )

    result = {
        "input_path": str(args.input_path),
        "output_path": str(args.output_path),
        "key_id": priv_key.key_id_hex,
        "plaintext_bytes": plaintext_len,
        "verified": True,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Archivo verificado y descifrado: {args.input_path} -> {args.output_path}")
        print(f"  Key ID:         {priv_key.key_id_hex}")
        print(f"  Texto plano:    {plaintext_len:,} bytes")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.input_path).read_bytes()
    header = inspect_envelope(raw)
    summary = header.to_summary_dict()

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Inspección de sobre: {args.input_path}")
        print(f"  Firma / Ver:    {summary['magic']} v{summary['version']}")
        print(f"  Suite:          {summary['suite']} (id={summary['suite_id']})")
        print(f"  Key ID:         {summary['key_id']}")
        print(f"  X25519 efímera: {summary['x25519_ephemeral_pk_bytes']} bytes")
        print(f"  ML-KEM-768 ct:  {summary['mlkem768_ciphertext_bytes']} bytes")
        print(f"  Nonce:          {summary['nonce_hex']} ({summary['nonce_bytes']} bytes)")
        print(f"  AAD:            {summary['aad_bytes']} bytes", end="")
        if summary["aad_utf8_preview"]:
            print(f" ({summary['aad_utf8_preview']!r})")
        else:
            print()
        print(
            f"  Carga útil:     {summary['plaintext_bytes']:,} bytes "
            f"(+ {summary['aead_tag_bytes']} B tag GCM)"
        )
        print(
            f"  Overhead:       {summary['overhead_bytes']:,} bytes "
            f"(base fija: {FIXED_OVERHEAD_BYTES} B)"
        )
        print(f"  Tamaño total:   {summary['total_bytes']:,} bytes")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    iterations = int(args.iterations)
    payload_bytes = int(args.payload_bytes)
    if iterations < 1:
        raise ValueError("--iterations debe ser >= 1.")
    if payload_bytes < 0:
        raise ValueError("--payload-bytes debe ser >= 0.")

    backend = get_default_backend()

    # Pre-generación de claves y artefactos para encaps/decaps/decrypt
    x25519_rcpt = X25519PrivateKey.generate()
    x25519_eph_pub = X25519PrivateKey.generate().public_key()

    mlkem_kp = backend.keygen()
    mlkem_encap = backend.encapsulate(mlkem_kp.public_key)

    hybrid_kp = generate_hybrid_keypair(backend=backend)
    hybrid_encap = hybrid_encapsulate(hybrid_kp.public_key, backend=backend)

    payload = os.urandom(payload_bytes)
    envelope = encrypt_bytes(payload, hybrid_kp.public_key, backend=backend)

    results: dict[str, Any] = {
        "backend": backend.name,
        "backend_description": backend.description,
        "iterations": iterations,
        "payload_bytes": payload_bytes,
        "benchmarks": {
            "x25519_keygen": _time_operation(X25519PrivateKey.generate, iterations),
            "x25519_exchange": _time_operation(
                lambda: x25519_rcpt.exchange(x25519_eph_pub), iterations
            ),
            "mlkem768_keygen": _time_operation(backend.keygen, iterations),
            "mlkem768_encaps": _time_operation(
                lambda: backend.encapsulate(mlkem_kp.public_key), iterations
            ),
            "mlkem768_decaps": _time_operation(
                lambda: backend.decapsulate(mlkem_kp.secret_key, mlkem_encap.ciphertext),
                iterations,
            ),
            "hybrid_keygen": _time_operation(
                lambda: generate_hybrid_keypair(backend=backend), iterations
            ),
            "hybrid_encaps": _time_operation(
                lambda: hybrid_encapsulate(hybrid_kp.public_key, backend=backend), iterations
            ),
            "hybrid_decaps": _time_operation(
                lambda: hybrid_decapsulate(
                    hybrid_kp.private_key,
                    x25519_ephemeral_public_key=hybrid_encap.x25519_ephemeral_public_key,
                    mlkem768_ciphertext=hybrid_encap.mlkem768_ciphertext,
                    backend=backend,
                ),
                iterations,
            ),
            "envelope_encrypt": _time_operation(
                lambda: encrypt_bytes(payload, hybrid_kp.public_key, backend=backend), iterations
            ),
            "envelope_decrypt": _time_operation(
                lambda: decrypt_bytes(envelope, hybrid_kp.private_key, backend=backend), iterations
            ),
        },
        "wire_sizes_bytes": {
            "x25519_public_key": X25519_KEY_BYTES,
            "mlkem768_public_key": MLKEM768_PUBLIC_KEY_BYTES,
            "mlkem768_ciphertext": MLKEM768_CIPHERTEXT_BYTES,
            "hybrid_public_key_raw": X25519_KEY_BYTES + MLKEM768_PUBLIC_KEY_BYTES,
            "envelope_fixed_overhead": FIXED_OVERHEAD_BYTES,
        },
    }

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"Benchmark ({iterations} iteraciones, carga útil={payload_bytes:,} B)")
        print(f"Backend: {backend.description}\n")
        header_line = (
            f"{'Operación':<22} {'Media (ms)':>10} {'Mediana (ms)':>13} "
            f"{'P95 (ms)':>10} {'Ops/seg':>12}"
        )
        print(header_line)
        print("-" * len(header_line))
        for op_name, stats in results["benchmarks"].items():
            print(
                f"{op_name:<22} {stats['mean_ms']:>10.4f} {stats['median_ms']:>13.4f} "
                f"{stats['p95_ms']:>10.4f} {stats['ops_per_sec']:>12.1f}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-hybrid",
        description=(
            "Toolkit de cifrado híbrido postcuántico por sobre "
            "(ML-KEM-768 FIPS 203 + X25519 + HKDF-SHA256 + AES-256-GCM)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_keygen = subparsers.add_parser(
        "keygen", help="Genera un par de claves híbridas X25519 + ML-KEM-768."
    )
    p_keygen.add_argument(
        "--out-dir",
        default=".",
        help="Directorio de salida para los archivos de clave (predeterminado: .)",
    )
    p_keygen.add_argument(
        "--name",
        default="recipient",
        help="Prefijo de nombre para las claves (predeterminado: recipient)",
    )
    p_keygen.add_argument(
        "--force",
        action="store_true",
        help="Sobrescribe archivos de clave si ya existen.",
    )
    p_keygen.add_argument("--json", action="store_true", help="Emite salida en formato JSON.")
    p_keygen.set_defaults(handler=_cmd_keygen)

    # encrypt
    p_enc = subparsers.add_parser("encrypt", help="Cifra un archivo en un sobre PQCH v1.")
    p_enc.add_argument("--pub", required=True, help="Ruta a la clave pública híbrida JSON.")
    p_enc.add_argument(
        "--in", dest="input_path", required=True, help="Ruta del archivo de entrada en texto plano."
    )
    p_enc.add_argument(
        "--out", dest="output_path", required=True, help="Ruta de salida para el sobre .pqch."
    )
    p_enc.add_argument(
        "--aad", default="", help="Metadatos autenticados opcionales en UTF-8 (AAD)."
    )
    p_enc.add_argument("--json", action="store_true", help="Emite salida en formato JSON.")
    p_enc.set_defaults(handler=_cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser("decrypt", help="Verifica y descifra un sobre PQCH v1.")
    p_dec.add_argument("--key", required=True, help="Ruta a la clave privada híbrida JSON.")
    p_dec.add_argument(
        "--in", dest="input_path", required=True, help="Ruta del sobre .pqch de entrada."
    )
    p_dec.add_argument(
        "--out", dest="output_path", required=True, help="Ruta del archivo descifrado de salida."
    )
    p_dec.add_argument(
        "--expected-aad",
        default=None,
        help="Cadena AAD UTF-8 esperada; falla si el AAD del sobre no coincide.",
    )
    p_dec.add_argument("--json", action="store_true", help="Emite salida en formato JSON.")
    p_dec.set_defaults(handler=_cmd_decrypt)

    # inspect
    p_ins = subparsers.add_parser("inspect", help="Inspecciona el encabezado de un sobre PQCH.")
    p_ins.add_argument(
        "--in", dest="input_path", required=True, help="Ruta del archivo .pqch a inspeccionar."
    )
    p_ins.add_argument("--json", action="store_true", help="Emite salida en formato JSON.")
    p_ins.set_defaults(handler=_cmd_inspect)

    # benchmark
    p_bench = subparsers.add_parser(
        "benchmark", help="Ejecuta micro-benchmarks criptográficos reales."
    )
    p_bench.add_argument(
        "--iterations",
        type=int,
        default=200,
        help="Número de iteraciones por operación (predeterminado: 200).",
    )
    p_bench.add_argument(
        "--payload-bytes",
        type=int,
        default=4096,
        help="Tamaño de carga útil en bytes para el benchmark de sobre (predeterminado: 4096).",
    )
    p_bench.add_argument("--json", action="store_true", help="Emite salida en formato JSON.")
    p_bench.set_defaults(handler=_cmd_benchmark)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = args.handler
    try:
        return handler(args)
    except (PQCError, FileNotFoundError, FileExistsError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
