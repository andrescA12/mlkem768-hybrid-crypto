"""Real cryptographic benchmark comparing Classical, Post-Quantum, and Hybrid KEMs.

Compares:
- Classical X25519 (RFC 7748, 128-bit classical security)
- Classical RSA-3072 OAEP-SHA256 (128-bit classical security baseline)
- Post-Quantum ML-KEM-768 (NIST FIPS 203, Category 3 / ~192-bit classical)
- Hybrid X25519 + ML-KEM-768 + HKDF-SHA256 (this toolkit)
- Full Hybrid Envelope Encryption (AES-256-GCM) with 1 KiB and 1 MiB payloads

Usage:
    python benchmarks/compare_kem.py
    python benchmarks/compare_kem.py --iterations 300 --rsa-iterations 20
    python benchmarks/compare_kem.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from pqc_hybrid.envelope import FIXED_OVERHEAD_BYTES, decrypt_bytes, encrypt_bytes
from pqc_hybrid.hybrid import (
    X25519_KEY_BYTES,
    generate_hybrid_keypair,
    hybrid_decapsulate,
    hybrid_encapsulate,
)
from pqc_hybrid.kem import (
    MLKEM768_CIPHERTEXT_BYTES,
    MLKEM768_PUBLIC_KEY_BYTES,
    get_default_backend,
)


@dataclass(frozen=True, slots=True)
class BenchMetric:
    scheme: str
    operation: str
    iterations: int
    mean_ms: float
    median_ms: float
    p95_ms: float
    ops_per_sec: float


def measure(
    scheme: str,
    operation: str,
    fn: Callable[[], Any],
    iterations: int,
) -> BenchMetric:
    """Execute ``fn`` with 1 warm-up call and ``iterations`` timed samples."""
    fn()
    samples_ms: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        samples_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)

    samples_sorted = sorted(samples_ms)
    mean_ms = statistics.fmean(samples_sorted)
    median_ms = statistics.median(samples_sorted)
    p95_idx = min(len(samples_sorted) - 1, round(0.95 * (len(samples_sorted) - 1)))
    p95_ms = samples_sorted[p95_idx]
    ops_per_sec = 1000.0 / mean_ms if mean_ms > 0 else 0.0
    return BenchMetric(
        scheme=scheme,
        operation=operation,
        iterations=iterations,
        mean_ms=round(mean_ms, 4),
        median_ms=round(median_ms, 4),
        p95_ms=round(p95_ms, 4),
        ops_per_sec=round(ops_per_sec, 1),
    )


def run_benchmarks(iterations: int, rsa_iterations: int) -> dict[str, Any]:
    backend = get_default_backend()

    # 1. X25519 setup
    x25519_rcpt = X25519PrivateKey.generate()
    x25519_rcpt_pub = x25519_rcpt.public_key()
    x25519_eph_pub = X25519PrivateKey.generate().public_key()

    # 2. RSA-3072 OAEP-SHA256 setup
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    rsa_pub = rsa_priv.public_key()
    rsa_pub_der = rsa_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    secret_32 = os.urandom(32)
    rsa_ct = rsa_pub.encrypt(secret_32, oaep)

    # 3. ML-KEM-768 setup
    mlkem_kp = backend.keygen()
    mlkem_encap = backend.encapsulate(mlkem_kp.public_key)

    # 4. Hybrid KEM setup
    hybrid_kp = generate_hybrid_keypair(backend=backend)
    hybrid_encap = hybrid_encapsulate(hybrid_kp.public_key, backend=backend)

    # 5. Hybrid Envelope setup (1 KiB & 1 MiB)
    payload_1k = os.urandom(1024)
    env_1k = encrypt_bytes(payload_1k, hybrid_kp.public_key, backend=backend)
    payload_1m = os.urandom(1024 * 1024)
    env_1m = encrypt_bytes(payload_1m, hybrid_kp.public_key, backend=backend)

    metrics: list[BenchMetric] = [
        # X25519
        measure("X25519", "KeyGen", X25519PrivateKey.generate, iterations),
        measure(
            "X25519",
            "Encaps (Ephemeral+ECDH)",
            lambda: X25519PrivateKey.generate().exchange(x25519_rcpt_pub),
            iterations,
        ),
        measure(
            "X25519",
            "Decaps (ECDH)",
            lambda: x25519_rcpt.exchange(x25519_eph_pub),
            iterations,
        ),
        # RSA-3072
        measure(
            "RSA-3072 (OAEP)",
            "KeyGen",
            lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
            max(3, min(rsa_iterations, 10)),
        ),
        measure(
            "RSA-3072 (OAEP)",
            "Encaps (Encrypt 32 B)",
            lambda: rsa_pub.encrypt(secret_32, oaep),
            rsa_iterations,
        ),
        measure(
            "RSA-3072 (OAEP)",
            "Decaps (Decrypt 32 B)",
            lambda: rsa_priv.decrypt(rsa_ct, oaep),
            rsa_iterations,
        ),
        # ML-KEM-768
        measure("ML-KEM-768 (FIPS 203)", "KeyGen", backend.keygen, iterations),
        measure(
            "ML-KEM-768 (FIPS 203)",
            "Encaps",
            lambda: backend.encapsulate(mlkem_kp.public_key),
            iterations,
        ),
        measure(
            "ML-KEM-768 (FIPS 203)",
            "Decaps",
            lambda: backend.decapsulate(mlkem_kp.secret_key, mlkem_encap.ciphertext),
            iterations,
        ),
        # Hybrid KEM
        measure(
            "Hybrid (X25519+ML-KEM-768)",
            "KeyGen",
            lambda: generate_hybrid_keypair(backend=backend),
            iterations,
        ),
        measure(
            "Hybrid (X25519+ML-KEM-768)",
            "Encaps",
            lambda: hybrid_encapsulate(hybrid_kp.public_key, backend=backend),
            iterations,
        ),
        measure(
            "Hybrid (X25519+ML-KEM-768)",
            "Decaps",
            lambda: hybrid_decapsulate(
                hybrid_kp.private_key,
                x25519_ephemeral_public_key=hybrid_encap.x25519_ephemeral_public_key,
                mlkem768_ciphertext=hybrid_encap.mlkem768_ciphertext,
                backend=backend,
            ),
            iterations,
        ),
        # Full Hybrid Envelope
        measure(
            "Hybrid Envelope (1 KiB)",
            "Encrypt",
            lambda: encrypt_bytes(payload_1k, hybrid_kp.public_key, backend=backend),
            iterations,
        ),
        measure(
            "Hybrid Envelope (1 KiB)",
            "Decrypt",
            lambda: decrypt_bytes(env_1k, hybrid_kp.private_key, backend=backend),
            iterations,
        ),
        measure(
            "Hybrid Envelope (1 MiB)",
            "Encrypt",
            lambda: encrypt_bytes(payload_1m, hybrid_kp.public_key, backend=backend),
            max(10, iterations // 10),
        ),
        measure(
            "Hybrid Envelope (1 MiB)",
            "Decrypt",
            lambda: decrypt_bytes(env_1m, hybrid_kp.private_key, backend=backend),
            max(10, iterations // 10),
        ),
    ]

    wire_sizes = [
        {
            "scheme": "X25519",
            "public_key_bytes": X25519_KEY_BYTES,
            "ciphertext_or_overhead_bytes": X25519_KEY_BYTES,
            "shared_secret_bytes": 32,
            "quantum_resistant": False,
        },
        {
            "scheme": "RSA-3072 (SPKI/OAEP)",
            "public_key_bytes": len(rsa_pub_der),
            "ciphertext_or_overhead_bytes": len(rsa_ct),
            "shared_secret_bytes": 32,
            "quantum_resistant": False,
        },
        {
            "scheme": "ML-KEM-768 (FIPS 203)",
            "public_key_bytes": MLKEM768_PUBLIC_KEY_BYTES,
            "ciphertext_or_overhead_bytes": MLKEM768_CIPHERTEXT_BYTES,
            "shared_secret_bytes": 32,
            "quantum_resistant": True,
        },
        {
            "scheme": "Hybrid KEM (X25519+ML-KEM-768)",
            "public_key_bytes": X25519_KEY_BYTES + MLKEM768_PUBLIC_KEY_BYTES,
            "ciphertext_or_overhead_bytes": X25519_KEY_BYTES + MLKEM768_CIPHERTEXT_BYTES,
            "shared_secret_bytes": 32,
            "quantum_resistant": True,
        },
        {
            "scheme": "Hybrid Envelope (PQCH v1, AAD=0)",
            "public_key_bytes": X25519_KEY_BYTES + MLKEM768_PUBLIC_KEY_BYTES,
            "ciphertext_or_overhead_bytes": FIXED_OVERHEAD_BYTES,
            "shared_secret_bytes": 32,
            "quantum_resistant": True,
        },
    ]

    return {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "backend": backend.name,
            "backend_description": backend.description,
        },
        "metrics": [asdict(m) for m in metrics],
        "wire_sizes": wire_sizes,
    }


def format_markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    lines = [
        f"### Benchmark Environment: Python {env['python']} | {env['backend_description']}",
        "",
        (
            "| Scheme | Operation | Iterations | Mean (ms) | "
            "Median (ms) | P95 (ms) | Throughput (ops/s) |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in report["metrics"]:
        lines.append(
            f"| {m['scheme']} | {m['operation']} | {m['iterations']} | "
            f"{m['mean_ms']:.4f} | {m['median_ms']:.4f} | {m['p95_ms']:.4f} | "
            f"{m['ops_per_sec']:,.1f} |"
        )
    lines.extend(
        [
            "",
            (
                "| Scheme | Public Key (B) | Ciphertext / Overhead (B) | "
                "Shared Secret (B) | Quantum-Resistant |"
            ),
            "| :--- | ---: | ---: | ---: | :---: |",
        ]
    )
    for w in report["wire_sizes"]:
        qr = "Yes" if w["quantum_resistant"] else "No"
        lines.append(
            f"| {w['scheme']} | {w['public_key_bytes']:,} | "
            f"{w['ciphertext_or_overhead_bytes']:,} | {w['shared_secret_bytes']} | {qr} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark classical, ML-KEM-768, and hybrid KEMs."
    )
    parser.add_argument(
        "--iterations", type=int, default=300, help="Iterations for fast primitives."
    )
    parser.add_argument(
        "--rsa-iterations",
        type=int,
        default=30,
        help="Iterations for RSA-3072 encrypt/decrypt.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    args = parser.parse_args(argv)

    report = run_benchmarks(iterations=args.iterations, rsa_iterations=args.rsa_iterations)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
