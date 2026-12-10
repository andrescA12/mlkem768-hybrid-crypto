"""Command-line interface for ``mlkem768-hybrid-crypto`` (entrypoint: ``pqc-hybrid``).

Subcommands:
    - ``keygen``: Generate a hybrid X25519 + ML-KEM-768 keypair.
    - ``encrypt``: Encrypt a file into a versioned ``PQCH`` v1 binary envelope.
    - ``decrypt``: Authenticate and decrypt a ``PQCH`` v1 binary envelope.
    - ``inspect``: Display envelope header metadata without requiring a private key.
    - ``benchmark``: Run real cryptographic micro-benchmarks on this host.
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
    """Measure latency statistics (ms) and throughput (ops/s) for a real crypto call."""
    # Warm-up call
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
                    f"Refusing to overwrite existing key file: {existing} "
                    "(use --force to overwrite)."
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
        print("Generated hybrid X25519 + ML-KEM-768 keypair")
        print(f"  Backend:      {backend.description}")
        print(f"  Suite:        {HYBRID_SUITE_NAME}")
        print(f"  Key ID:       {kp.public_key.key_id_hex}")
        print(f"  Fingerprint:  {kp.public_key.fingerprint}")
        print(f"  Public key:   {pub_path}")
        print(f"  Private key:  {priv_path}")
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
        print(f"Encrypted {args.input_path} -> {args.output_path}")
        print(f"  Suite:        {header.suite_name}")
        print(f"  Key ID:       {header.key_id_hex}")
        print(f"  Plaintext:    {header.ciphertext_size:,} bytes")
        print(f"  Overhead:     {header.overhead_bytes:,} bytes (header + 16 B GCM tag)")
        print(f"  Total size:   {header.total_size:,} bytes")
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
        print(f"Decrypted and authenticated {args.input_path} -> {args.output_path}")
        print(f"  Key ID:       {priv_key.key_id_hex}")
        print(f"  Plaintext:    {plaintext_len:,} bytes")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.input_path).read_bytes()
    header = inspect_envelope(raw)
    summary = header.to_summary_dict()

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Envelope Inspection: {args.input_path}")
        print(f"  Magic / Ver:  {summary['magic']} v{summary['version']}")
        print(f"  Suite:        {summary['suite']} (id={summary['suite_id']})")
        print(f"  Key ID:       {summary['key_id']}")
        print(f"  X25519 eph:   {summary['x25519_ephemeral_pk_bytes']} bytes")
        print(f"  ML-KEM-768:   {summary['mlkem768_ciphertext_bytes']} bytes")
        print(f"  Nonce:        {summary['nonce_hex']} ({summary['nonce_bytes']} bytes)")
        print(f"  AAD:          {summary['aad_bytes']} bytes", end="")
        if summary["aad_utf8_preview"]:
            print(f" ({summary['aad_utf8_preview']!r})")
        else:
            print()
        print(
            f"  Payload:      {summary['plaintext_bytes']:,} bytes "
            f"(+ {summary['aead_tag_bytes']} B GCM tag)"
        )
        print(
            f"  Overhead:     {summary['overhead_bytes']:,} bytes "
            f"(fixed baseline: {FIXED_OVERHEAD_BYTES} B)"
        )
        print(f"  Total size:   {summary['total_bytes']:,} bytes")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    iterations = int(args.iterations)
    payload_bytes = int(args.payload_bytes)
    if iterations < 1:
        raise ValueError("--iterations must be >= 1.")
    if payload_bytes < 0:
        raise ValueError("--payload-bytes must be >= 0.")

    backend = get_default_backend()

    # Pre-generate keys and artifacts for encaps/decaps/decrypt benchmarks
    x25519_rcpt = X25519PrivateKey.generate()
    x25519_eph_pub = X25519PrivateKey.generate().public_key()

    mlkem_kp = backend.keygen()
    mlkem_encap = backend.encapsulate(mlkem_kp.public_key)

    hybrid_kp = generate_hybrid_keypair(backend=backend)
    hybrid_encap = hybrid_encapsulate(hybrid_kp.public_key, backend=backend)

    payload = os.urandom(payload_bytes)
    envelope = encrypt_bytes(payload, hybrid_kp.public_key, backend=backend)

    from pqc_hybrid.envelope import decrypt_bytes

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
                lambda: backend.decapsulate(mlkem_kp.secret_key, mlkem_encap.ciphertext), iterations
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
        print(f"Benchmark ({iterations} iterations, payload={payload_bytes:,} B)")
        print(f"Backend: {backend.description}\n")
        header_line = (
            f"{'Operation':<22} {'Mean (ms)':>10} {'Median (ms)':>12} "
            f"{'P95 (ms)':>10} {'Ops/sec':>12}"
        )
        print(header_line)
        print("-" * len(header_line))
        for op_name, stats in results["benchmarks"].items():
            print(
                f"{op_name:<22} {stats['mean_ms']:>10.4f} {stats['median_ms']:>12.4f} "
                f"{stats['p95_ms']:>10.4f} {stats['ops_per_sec']:>12.1f}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-hybrid",
        description=(
            "Post-quantum hybrid envelope encryption toolkit "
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
        "keygen", help="Generate a hybrid X25519 + ML-KEM-768 keypair."
    )
    p_keygen.add_argument(
        "--out-dir", default=".", help="Output directory for key files (default: .)"
    )
    p_keygen.add_argument(
        "--name", default="recipient", help="Filename prefix (default: recipient)"
    )
    p_keygen.add_argument("--force", action="store_true", help="Overwrite existing key files.")
    p_keygen.add_argument("--json", action="store_true", help="Output JSON.")
    p_keygen.set_defaults(handler=_cmd_keygen)

    # encrypt
    p_enc = subparsers.add_parser("encrypt", help="Encrypt a file into a PQCH v1 envelope.")
    p_enc.add_argument("--pub", required=True, help="Path to recipient hybrid public key JSON.")
    p_enc.add_argument(
        "--in", dest="input_path", required=True, help="Path to plaintext input file."
    )
    p_enc.add_argument(
        "--out", dest="output_path", required=True, help="Path to output .pqch envelope."
    )
    p_enc.add_argument("--aad", default="", help="Optional UTF-8 authenticated metadata (AAD).")
    p_enc.add_argument("--json", action="store_true", help="Output JSON.")
    p_enc.set_defaults(handler=_cmd_encrypt)

    # decrypt
    p_dec = subparsers.add_parser("decrypt", help="Authenticate and decrypt a PQCH v1 envelope.")
    p_dec.add_argument("--key", required=True, help="Path to recipient hybrid private key JSON.")
    p_dec.add_argument(
        "--in", dest="input_path", required=True, help="Path to input .pqch envelope."
    )
    p_dec.add_argument(
        "--out", dest="output_path", required=True, help="Path to output plaintext file."
    )
    p_dec.add_argument(
        "--expected-aad",
        default=None,
        help="Optional expected UTF-8 AAD string; fails if envelope AAD differs.",
    )
    p_dec.add_argument("--json", action="store_true", help="Output JSON.")
    p_dec.set_defaults(handler=_cmd_decrypt)

    # inspect
    p_ins = subparsers.add_parser("inspect", help="Inspect PQCH envelope header metadata.")
    p_ins.add_argument(
        "--in", dest="input_path", required=True, help="Path to .pqch envelope file."
    )
    p_ins.add_argument("--json", action="store_true", help="Output JSON.")
    p_ins.set_defaults(handler=_cmd_inspect)

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Run live cryptographic micro-benchmarks.")
    p_bench.add_argument(
        "--iterations",
        type=int,
        default=200,
        help="Iterations per operation (default: 200).",
    )
    p_bench.add_argument(
        "--payload-bytes",
        type=int,
        default=4096,
        help="Payload size in bytes for envelope encryption benchmark (default: 4096).",
    )
    p_bench.add_argument("--json", action="store_true", help="Output JSON.")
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
