# `mlkem768-hybrid-crypto`

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![NIST FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20(ML--KEM--768)-0A66C2.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![Cipher Suite](https://img.shields.io/badge/suite-X25519%20%2B%20ML--KEM--768%20%2B%20AES--256--GCM-2ea44f.svg)](#cryptographic-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Production-grade Python toolkit and CLI (`pqc-hybrid`) for **post-quantum hybrid envelope encryption**, combining **ML-KEM-768 (NIST FIPS 203)** + **X25519 (RFC 7748)** + **transcript-bound HKDF-SHA256 (RFC 5869)** + **AES-256-GCM (NIST SP 800-38D)**.

![ML-KEM-768 Hybrid Cryptography Overview](docs/assets/mlkem768-infografia.jpg)

---

## Why Hybrid Post-Quantum Encryption?

Classical public-key algorithms (RSA, ECDH/X25519) are vulnerable to Shor's algorithm on a cryptographically relevant quantum computer (CRQC). Adversaries already execute **Harvest Now, Decrypt Later (HNDL)** attacks—recording sensitive encrypted data today to decrypt it years from now.

A **hybrid KEM** defends against both worlds simultaneously:
- **Post-Quantum Assurance (ML-KEM-768, NIST FIPS 203, Category 3):** Protects confidentiality against quantum adversaries with lattice-based Module-LWE security (~192-bit classical / AES-192 equivalent).
- **Classical Assurance (X25519, RFC 7748):** Preserves battle-tested 128-bit classical security even if a future cryptanalytic breakthrough weakens lattice assumptions.
- **Defense-in-Depth:** Confidentiality holds as long as **at least one** of X25519 or ML-KEM-768 remains secure.

---

## Cryptographic Architecture

### 1. Hybrid KEM Combiner (`src/pqc_hybrid/hybrid.py`)

Aligned with IETF hybrid KEM combiner recommendations (`draft-irtf-cfrg-hybrid-kems` / X-Wing), both shared secrets are combined with **full transcript binding** (ciphertexts and recipient public keys bound into `HKDF-SHA256` `info`) to provide IND-CCA2 and key/ciphertext-binding security:

```mermaid
flowchart LR
    subgraph Recipient["Recipient Static Public Key (1,216 B raw)"]
        PK_X["X25519 pk (32 B)"]
        PK_M["ML-KEM-768 ek (1,184 B)"]
    end

    subgraph Sender["Hybrid Encapsulation"]
        EPH["Ephemeral X25519 sk/pk (32 B)"] --> ECDH["X25519 ECDH -> ss_x25519 (32 B)"]
        PK_X --> ECDH
        PK_M --> MLKEM["ML-KEM-768.Encaps -> ct (1,088 B), ss_mlkem (32 B)"]
        ECDH --> HKDF["HKDF-SHA256<br/>IKM: ss_mlkem || ss_x25519<br/>Info: label || ct || eph_pk || rcpt_pks || ctx"]
        MLKEM --> HKDF
    end

    subgraph Envelope["PQCH v1 Envelope (AES-256-GCM)"]
        HKDF --> DEK["HKDF-SHA256 (salt=96-bit nonce)<br/>-> 256-bit DEK"]
        DEK --> GCM["AES-256-GCM<br/>AAD = Full Binary Header + User AAD"]
        GCM --> OUT["PQCH v1 Binary Envelope<br/>(Fixed Overhead: 1,169 B)"]
    end
```

### 2. Versioned Binary Wire Format (`PQCH` v1 — `src/pqc_hybrid/envelope.py`)

Every encrypted artifact is a self-describing, inspectable binary envelope (big-endian):

| Offset | Field | Size (Bytes) | Description |
| ---: | :--- | ---: | :--- |
| `0` | `magic` | 4 | ASCII `PQCH` |
| `4` | `version` | 1 | Format version (`0x01`) |
| `5` | `suite_id` | 1 | `0x01` = `X25519+ML-KEM-768+HKDF-SHA256+AES-256-GCM` |
| `6` | `flags` | 1 | Reserved (`0x00`; unknown non-zero flags rejected) |
| `7` | `key_id` | 8 | First 8 bytes of `SHA-256(domain || x25519_pk || mlkem_pk)` |
| `15` | `x25519_ephemeral_pk` | 32 | Sender ephemeral X25519 public key |
| `47` | `mlkem_ct_len` | 2 | `uint16` (`1088`) |
| `49` | `mlkem_ciphertext` | 1,088 | FIPS 203 ML-KEM-768 ciphertext |
| `1137` | `nonce` | 12 | Fresh 96-bit CSPRNG nonce (`os.urandom(12)`) |
| `1149` | `aad_len` | 4 | `uint32` length of optional caller AAD (max 64 KiB) |
| `1153` | `aad` | `N` | Optional authenticated metadata |
| `1153+N` | `ciphertext + tag` | `|P| + 16` | AES-256-GCM ciphertext + 128-bit authentication tag |

- **Fixed Envelope Overhead (AAD = 0):** **1,169 bytes** (1,153-byte header + 16-byte GCM tag).
- **Full Header Authentication:** The entire serialized header (`magic` through `aad`) is passed as AES-256-GCM `associated_data`. Flipping any single bit anywhere in the header, ML-KEM ciphertext, ephemeral key, nonce, AAD, payload, or GCM tag causes authentication to fail.
- **FIPS 203 Implicit Rejection Preserved:** A corrupted 1,088-byte ML-KEM-768 ciphertext does **not** raise an oracle exception during KEM decapsulation; instead it deterministically yields `J(z || c)`, which derives a mismatched DEK and fails cleanly at AES-256-GCM tag verification (`DecryptionError`).

---

## ML-KEM-768 Backend Resolution

`src/pqc_hybrid/kem.py` provides a strict, backend-agnostic abstraction with automatic priority resolution (zero mocks—real cryptography only):

| Priority | Backend | Secret Key Format | Status | Notes |
| :---: | :--- | :--- | :---: | :--- |
| **1 (Active)** | `cryptography` (OpenSSL 3.5+/4.x native) | 64-byte FIPS 203 seed `(d \|\| z)` | **Production-grade** | Constant-time native implementation via Rust/OpenSSL bindings (verified with `cryptography 51.0.1` + `OpenSSL 4.1.1`). |
| **2** | `liboqs-python` (`oqs`) | 2,400-byte expanded `dk` | **Production / C** | Optional extra (`pip install -e ".[liboqs]"`). |
| **3** | `kyber-py` (`ML_KEM_768`) | 2,400-byte expanded `dk` | **Reference / Educational** | Pure-Python fallback (`pip install -e ".[reference]"`). **Not** hardened against timing side-channels; intended only for environments without compiled C/Rust crypto libraries. |

---

## Installation

Requires **Python 3.11+**.

```bash
git clone https://github.com/andrescA12/mlkem768-hybrid-crypto.git
cd mlkem768-hybrid-crypto

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

Verify installation and active cryptographic backend:

```bash
pqc-hybrid --version
pqc-hybrid benchmark --iterations 50
```

---

## CLI Usage (`pqc-hybrid`)

All commands support `--json` for structured machine-readable output in CI/CD pipelines.

### 1. Generate a Hybrid Keypair

```bash
pqc-hybrid keygen --out-dir ./keys --name alice
```

Creates:
- `keys/alice.pub.json` — Shareable hybrid public key (X25519 + ML-KEM-768 + SHA-256 fingerprint)
- `keys/alice.key.json` — Sensitive private key (written with `0600` permissions on POSIX; never commit to Git)

### 2. Encrypt a File

```bash
pqc-hybrid encrypt \
  --pub ./keys/alice.pub.json \
  --in ./secret.pdf \
  --out ./secret.pdf.pqch \
  --aad "doc=secret.pdf;classification=confidential"
```

### 3. Inspect Envelope Metadata (No Private Key Needed)

```bash
pqc-hybrid inspect --in ./secret.pdf.pqch
```

### 4. Authenticate & Decrypt

```bash
pqc-hybrid decrypt \
  --key ./keys/alice.key.json \
  --in ./secret.pdf.pqch \
  --out ./secret.recovered.pdf \
  --expected-aad "doc=secret.pdf;classification=confidential"
```

### 5. Run Built-in Micro-Benchmarks

```bash
pqc-hybrid benchmark --iterations 200 --payload-bytes 4096
```

---

## Python API Usage

```python
from pqc_hybrid import (
    decrypt_bytes,
    encrypt_bytes,
    generate_hybrid_keypair,
    inspect_envelope,
)

# 1. Recipient generates a hybrid X25519 + ML-KEM-768 keypair
keypair = generate_hybrid_keypair()

# 2. Sender encrypts plaintext with optional authenticated metadata (AAD)
envelope = encrypt_bytes(
    b"Post-quantum protected payload",
    keypair.public_key,
    aad=b"tenant=finops;env=prod",
)

# 3. Any service can inspect version/suite/key_id without holding the private key
header = inspect_envelope(envelope)
print(header.suite_name, header.key_id_hex, header.overhead_bytes)

# 4. Recipient verifies header/AAD/tag and decrypts
plaintext = decrypt_bytes(
    envelope,
    keypair.private_key,
    expected_aad=b"tenant=finops;env=prod",
)
assert plaintext == b"Post-quantum protected payload"
```

---

## Real Cryptographic Benchmarks

Measured via `python benchmarks/compare_kem.py --iterations 300 --rsa-iterations 30` using real cryptography (zero mocks).

**Environment:** Python `3.12.14` | `cryptography 51.0.1` (`OpenSSL 4.1.1`, native FIPS 203 ML-KEM-768 with 64-byte seed)

### Latency & Throughput

| Scheme | Operation | Iterations | Mean (ms) | Median (ms) | P95 (ms) | Throughput (ops/s) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| X25519 | KeyGen | 300 | 0.0335 | 0.0334 | 0.0341 | 29,842.4 |
| X25519 | Encaps (Ephemeral+ECDH) | 300 | 0.0638 | 0.0633 | 0.0664 | 15,671.8 |
| X25519 | Decaps (ECDH) | 300 | 0.0302 | 0.0298 | 0.0328 | 33,081.9 |
| RSA-3072 (OAEP) | KeyGen | 10 | 144.3839 | 146.6281 | 258.0504 | 6.9 |
| RSA-3072 (OAEP) | Encaps (Encrypt 32 B) | 30 | 0.0404 | 0.0401 | 0.0415 | 24,770.9 |
| RSA-3072 (OAEP) | Decaps (Decrypt 32 B) | 30 | 0.9379 | 0.9226 | 1.2247 | 1,066.2 |
| **ML-KEM-768 (FIPS 203)** | **KeyGen** | 300 | **0.1971** | **0.1787** | **0.2832** | **5,072.9** |
| **ML-KEM-768 (FIPS 203)** | **Encaps** | 300 | **0.0613** | **0.0588** | **0.0783** | **16,301.7** |
| **ML-KEM-768 (FIPS 203)** | **Decaps** | 300 | **0.2222** | **0.2092** | **0.2844** | **4,499.7** |
| **Hybrid (X25519+ML-KEM-768)** | **KeyGen** | 300 | **0.2501** | **0.2500** | **0.2656** | **3,998.4** |
| **Hybrid (X25519+ML-KEM-768)** | **Encaps** | 300 | **0.1430** | **0.1383** | **0.1996** | **6,992.9** |
| **Hybrid (X25519+ML-KEM-768)** | **Decaps** | 300 | **0.2847** | **0.2826** | **0.2970** | **3,512.6** |
| Hybrid Envelope (1 KiB) | Encrypt | 300 | 0.2078 | 0.1686 | 0.3558 | 4,811.3 |
| Hybrid Envelope (1 KiB) | Decrypt | 300 | 0.3777 | 0.3266 | 0.5687 | 2,647.7 |
| Hybrid Envelope (1 MiB) | Encrypt | 30 | 1.0894 | 1.0471 | 1.4656 | 918.0 |
| Hybrid Envelope (1 MiB) | Decrypt | 30 | 1.0545 | 1.0187 | 1.3196 | 948.3 |

### Wire Size Comparison

| Scheme | Public Key (B) | Ciphertext / Overhead (B) | Shared Secret (B) | Quantum-Resistant |
| :--- | ---: | ---: | ---: | :---: |
| X25519 | 32 | 32 | 32 | No |
| RSA-3072 (SPKI/OAEP) | 422 | 384 | 32 | No |
| ML-KEM-768 (FIPS 203) | 1,184 | 1,088 | 32 | Yes |
| Hybrid KEM (X25519+ML-KEM-768) | 1,216 | 1,120 | 32 | Yes |
| **Hybrid Envelope (`PQCH` v1, AAD=0)** | **1,216** | **1,169** | **32** | **Yes** |

**Key takeaway:** Hybrid X25519 + ML-KEM-768 encapsulation runs in **~0.14 ms** (~7,000 ops/sec)—over **700× faster keygen** and **3.3× faster decapsulation** than RSA-3072—for just **1,169 bytes** of fixed envelope overhead.

---

## Docker Usage

Build and run the hardened multi-stage non-root container:

```bash
docker build -t mlkem768-hybrid-crypto .
docker run --rm mlkem768-hybrid-crypto benchmark --iterations 50
```

Encrypt/decrypt files mounted from a local directory:

```bash
docker run --rm -v "$(pwd)/work:/work" mlkem768-hybrid-crypto \
  keygen --out-dir /work/keys --name service
```

---

## Testing & Quality Gates

All 41 tests execute **100% real cryptographic operations**:

```bash
pytest -v                        # FIPS 203 sizes, implicit rejection, tamper tests, CLI E2E
ruff check src tests benchmarks  # Linting + Bandit security rules (S)
ruff format --check src tests benchmarks
mypy src tests benchmarks        # Strict static type checking
```

---

## Threat Model & Non-Goals

- **In Scope:** Confidentiality and integrity of data at rest / in transit against classical and quantum (HNDL) eavesdroppers, active ciphertext/header tampering, key-substitution, and chosen-ciphertext (IND-CCA2) decapsulation oracle attacks.
- **Out of Scope (Non-Goals):**
  - *Sender authentication / non-repudiation:* Envelope encryption is anonymous-sender (anyone with the recipient's public key can encrypt). Pair with hybrid digital signatures (e.g., **ML-DSA-65 + Ed25519**) when sender authenticity is required.
  - *Chunked streaming for multi-GB files:* `encrypt_bytes` / `encrypt_file` operates in memory using a single AES-256-GCM AEAD call (optimal for payloads up to tens of MiB). Multi-GB streaming requires chunked AEAD framing (e.g., `STREAM` construction with per-chunk nonces and final-block flags).
  - *Private key encryption at rest (HSM/KMS):* `.key.json` files store raw key material with `0600` permissions; production deployments should wrap private keys using a KMS/HSM or passphrase-based KDF (Argon2id).

---

## Project Structure

```text
mlkem768-hybrid-crypto/
├── .github/
│   └── workflows/
│       └── ci.yml                  # Matrix CI: ruff, mypy (strict), pytest, CLI smoke test
├── benchmarks/
│   └── compare_kem.py              # X25519 vs RSA-3072 vs ML-KEM-768 vs Hybrid benchmarks
├── docs/
│   └── assets/
│       └── mlkem768-infografia.jpg # Architecture infographic asset path
├── src/
│   └── pqc_hybrid/
│       ├── __init__.py             # Public SDK exports
│       ├── kem.py                  # ML-KEM-768 backend abstraction (cryptography / liboqs / kyber-py)
│       ├── hybrid.py               # X25519 + ML-KEM-768 + transcript-bound HKDF-SHA256
│       ├── envelope.py             # Versioned PQCH v1 wire format + AES-256-GCM
│       └── cli.py                  # `pqc-hybrid` CLI (keygen, encrypt, decrypt, inspect, benchmark)
├── tests/
│   ├── test_fips203_sizes.py       # Exact NIST FIPS 203 parameter sizes & boundary checks
│   ├── test_implicit_rejection.py  # Deterministic J(z || c) implicit rejection & AEAD failure
│   └── test_hybrid_roundtrip.py    # Roundtrip, full-field tamper resistance & CLI E2E tests
├── .gitignore
├── Dockerfile
├── LICENSE
├── pyproject.toml
└── README.md
```

---

## Standards & References

- **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* (August 2024).
- **RFC 7748** — *Elliptic Curves for Security (X25519)*.
- **RFC 5869** — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
- **NIST SP 800-38D** — *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*.
- **IETF `draft-irtf-cfrg-hybrid-kems` / X-Wing** — *Hybrid Key Encapsulation Mechanisms with Transcript Binding*.

## License

Released under the [MIT License](LICENSE).
