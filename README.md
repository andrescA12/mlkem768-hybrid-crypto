# `mlkem768-hybrid-crypto`

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![NIST FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20(ML--KEM--768)-0A66C2.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![Suite Criptográfica](https://img.shields.io/badge/suite-X25519%20%2B%20ML--KEM--768%20%2B%20AES--256--GCM-2ea44f.svg)](#arquitectura-criptográfica)
[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-yellow.svg)](LICENSE)

Toolkit y CLI (`pqc-hybrid`) en Python para **cifrado híbrido postcuántico (*envelope encryption*)**, combinando **ML-KEM-768 (NIST FIPS 203)** + **X25519 (RFC 7748)** + **HKDF-SHA256 (RFC 5869)** + **AES-256-GCM (NIST SP 800-38D)**.

![Infografía ML-KEM-768 Criptografía Postcuántica](docs/assets/mlkem768-infografia.jpg)

---

## ¿Por qué usar cifrado híbrido postcuántico hoy?

Los algoritmos clásicos de clave pública que protegen casi todo Internet hoy (RSA, ECDH/X25519) podrán romperse cuando exista un computador cuántico criptográficamente relevante mediante el algoritmo de Shor. El problema no es solo futuro: hoy ya ocurre el ataque **"Harvest Now, Decrypt Later" (captura hoy, descifra después)**, donde un atacante almacena datos cifrados sensibles hoy para descifrarlos en unos años.

La respuesta práctica de la industria es la **criptografía híbrida**:
- **Protección postcuántica (ML-KEM-768, NIST FIPS 203, Nivel 3):** seguridad basada en retículos (*Module-LWE*, equivalente aproximado a AES-192) resistente a ataques cuánticos.
- **Respaldo clásico probado (X25519, RFC 7748):** mantiene décadas de escrutinio y 128 bits de seguridad clásica por si surgiera algún avance criptoanalítico contra retículos.
- **Defensa en profundidad:** tus datos siguen protegidos mientras **al menos uno** de los dos algoritmos (X25519 o ML-KEM-768) se mantenga seguro.

---

## Arquitectura criptográfica

### 1. Combinador híbrido KEM (`src/pqc_hybrid/hybrid.py`)

Siguiendo las recomendaciones del IETF (`draft-irtf-cfrg-hybrid-kems` / X-Wing), los dos secretos compartidos se combinan con **HKDF-SHA256** vinculando toda la transcripción (ciphertexts y claves públicas en el campo `info`) para garantizar seguridad IND-CCA2 y evitar ataques de sustitución de claves:

```mermaid
flowchart LR
    subgraph Receptor["Clave Pública Híbrida del Receptor (1,216 B)"]
        PK_X["X25519 pk (32 B)"]
        PK_M["ML-KEM-768 ek (1,184 B)"]
    end

    subgraph Emisor["Encapsulación Híbrida"]
        EPH["X25519 efímera sk/pk (32 B)"] --> ECDH["X25519 ECDH -> ss_x25519 (32 B)"]
        PK_X --> ECDH
        PK_M --> MLKEM["ML-KEM-768.Encaps -> ct (1,088 B), ss_mlkem (32 B)"]
        ECDH --> HKDF["HKDF-SHA256<br/>IKM: ss_mlkem || ss_x25519<br/>Info: etiqueta || ct || eph_pk || rcpt_pks || ctx"]
        MLKEM --> HKDF
    end

    subgraph Sobre["Sobre Binario PQCH v1 (AES-256-GCM)"]
        HKDF --> DEK["HKDF-SHA256 (salt=nonce de 96 bits)<br/>-> DEK de 256 bits"]
        DEK --> GCM["AES-256-GCM<br/>AAD = Encabezado completo + AAD del usuario"]
        GCM --> OUT["Sobre PQCH v1<br/>(Overhead fijo: 1,169 B)"]
    end
```

### 2. Formato binario versionado (`PQCH` v1 — `src/pqc_hybrid/envelope.py`)

Cada archivo cifrado se guarda en un sobre binario autodescriptivo que puedes inspeccionar sin tener la clave privada:

| Offset | Campo | Tamaño (bytes) | Descripción |
| ---: | :--- | ---: | :--- |
| `0` | `magic` | 4 | Firma ASCII `PQCH` |
| `4` | `version` | 1 | Versión del formato (`0x01`) |
| `5` | `suite_id` | 1 | `0x01` = `X25519+ML-KEM-768+HKDF-SHA256+AES-256-GCM` |
| `6` | `flags` | 1 | Reservado (`0x00`; cualquier valor desconocido se rechaza) |
| `7` | `key_id` | 8 | Primeros 8 bytes de `SHA-256(dominio || x25519_pk || mlkem_pk)` |
| `15` | `x25519_ephemeral_pk` | 32 | Clave pública efímera X25519 del emisor |
| `47` | `mlkem_ct_len` | 2 | Entero `uint16` (`1088`) |
| `49` | `mlkem_ciphertext` | 1,088 | Texto cifrado ML-KEM-768 (FIPS 203) |
| `1137` | `nonce` | 12 | Nonce aleatorio de 96 bits (`os.urandom(12)`) por cada sobre |
| `1149` | `aad_len` | 4 | Longitud `uint32` de los metadatos autenticados opcionales (máx. 64 KiB) |
| `1153` | `aad` | `N` | Metadatos opcionales autenticados (AAD) |
| `1153+N` | `ciphertext + tag` | `|P| + 16` | Datos cifrados con AES-256-GCM + etiqueta de autenticación de 128 bits |

- **Overhead fijo (sin AAD):** **1,169 bytes** (1,153 B de encabezado + 16 B de tag GCM).
- **Encabezado 100% autenticado:** todo el encabezado binario (`magic` hasta `aad`) entra como `associated_data` en AES-256-GCM. Si alguien altera un solo bit en cualquier campo del sobre, el descifrado falla inmediatamente.
- **Rechazo implícito FIPS 203 intacto:** si alguien modifica el ciphertext de ML-KEM-768 (manteniendo 1,088 bytes), `Decaps` **no lanza un error ni filtra información**; devuelve una clave pseudoaleatoria determinista `J(z || c)`, que luego hace fallar limpiamente la verificación del tag AES-256-GCM (`DecryptionError`).

---

## Selección automática del backend ML-KEM-768

El módulo `src/pqc_hybrid/kem.py` detecta automáticamente el mejor backend real disponible en tu sistema (cero *mocks*, todo corre criptografía real):

| Prioridad | Backend | Formato clave privada | Nivel | Notas |
| :---: | :--- | :--- | :---: | :--- |
| **1 (Activo)** | `cryptography` (OpenSSL 3.5+/4.x nativo) | Semilla FIPS 203 de 64 bytes `(d \|\| z)` | **Producción** | Implementación nativa en tiempo constante vía Rust/OpenSSL (verificado con `cryptography 51.0.1` + `OpenSSL 4.1.1`). |
| **2** | `liboqs-python` (`oqs`) | Clave expandida `dk` de 2,400 bytes | **Producción / C** | Extra opcional (`pip install -e ".[liboqs]"`). |
| **3** | `kyber-py` (`ML_KEM_768`) | Clave expandida `dk` de 2,400 bytes | **Referencia / Educativo** | Alternativa en Python puro (`pip install -e ".[reference]"`). **No** protege contra ataques de canal lateral (*timing*); úsalo solo si no tienes librerías C/Rust compiladas. |

---

## Instalación rápida

Requiere **Python 3.11+**.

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

Verifica que todo funcione y revisa qué backend detectó tu máquina:

```bash
pqc-hybrid --version
pqc-hybrid benchmark --iterations 50
```

---

## Uso desde la terminal (`pqc-hybrid`)

Todos los comandos aceptan `--json` si quieres integrarlos en scripts o pipelines de CI/CD.

### 1. Generar un par de claves híbridas

```bash
pqc-hybrid keygen --out-dir ./keys --name alice
```

Esto crea:
- `keys/alice.pub.json` — Clave pública híbrida (puedes compartirla sin riesgo).
- `keys/alice.key.json` — Clave privada (permisos `0600` en Linux/macOS; **nunca la subas a Git**).

### 2. Cifrar un archivo

```bash
pqc-hybrid encrypt \
  --pub ./keys/alice.pub.json \
  --in ./documento.pdf \
  --out ./documento.pdf.pqch \
  --aad "archivo=documento.pdf;nivel=confidencial"
```

### 3. Inspeccionar un sobre cifrado (sin clave privada)

```bash
pqc-hybrid inspect --in ./documento.pdf.pqch
```

### 4. Verificar y descifrar

```bash
pqc-hybrid decrypt \
  --key ./keys/alice.key.json \
  --in ./documento.pdf.pqch \
  --out ./documento.recuperado.pdf \
  --expected-aad "archivo=documento.pdf;nivel=confidencial"
```

### 5. Correr benchmarks reales en tu equipo

```bash
pqc-hybrid benchmark --iterations 200 --payload-bytes 4096
```

---

## Uso como librería en Python

```python
from pqc_hybrid import (
    decrypt_bytes,
    encrypt_bytes,
    generate_hybrid_keypair,
    inspect_envelope,
)

# 1. El receptor genera su par de claves híbridas (X25519 + ML-KEM-768)
keypair = generate_hybrid_keypair()

# 2. El emisor cifra los datos con metadatos autenticados opcionales (AAD)
sobre = encrypt_bytes(
    b"Mensaje confidencial listo para la era postcuantica",
    keypair.public_key,
    aad=b"area=finanzas;entorno=produccion",
)

# 3. Cualquier servicio puede revisar metadatos del sobre sin la clave privada
header = inspect_envelope(sobre)
print(header.suite_name, header.key_id_hex, header.overhead_bytes)

# 4. El receptor verifica integridad/autenticidad y descifra
mensaje = decrypt_bytes(
    sobre,
    keypair.private_key,
    expected_aad=b"area=finanzas;entorno=produccion",
)
assert mensaje == b"Mensaje confidencial listo para la era postcuantica"
```

---

## Benchmarks reales

Resultados medidos ejecutando `python benchmarks/compare_kem.py --iterations 300 --rsa-iterations 30` con criptografía real (sin mocks).

**Entorno:** Python `3.12.14` | `cryptography 51.0.1` (`OpenSSL 4.1.1`, ML-KEM-768 nativo FIPS 203)

### Latencia y rendimiento

| Esquema | Operación | Iteraciones | Media (ms) | Mediana (ms) | P95 (ms) | Operaciones/seg |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| X25519 | KeyGen | 300 | 0.0335 | 0.0334 | 0.0341 | 29,842.4 |
| X25519 | Encaps (Efímera + ECDH) | 300 | 0.0638 | 0.0633 | 0.0664 | 15,671.8 |
| X25519 | Decaps (ECDH) | 300 | 0.0302 | 0.0298 | 0.0328 | 33,081.9 |
| RSA-3072 (OAEP) | KeyGen | 10 | 144.3839 | 146.6281 | 258.0504 | 6.9 |
| RSA-3072 (OAEP) | Encaps (Cifrar 32 B) | 30 | 0.0404 | 0.0401 | 0.0415 | 24,770.9 |
| RSA-3072 (OAEP) | Decaps (Descifrar 32 B) | 30 | 0.9379 | 0.9226 | 1.2247 | 1,066.2 |
| **ML-KEM-768 (FIPS 203)** | **KeyGen** | 300 | **0.1971** | **0.1787** | **0.2832** | **5,072.9** |
| **ML-KEM-768 (FIPS 203)** | **Encaps** | 300 | **0.0613** | **0.0588** | **0.0783** | **16,301.7** |
| **ML-KEM-768 (FIPS 203)** | **Decaps** | 300 | **0.2222** | **0.2092** | **0.2844** | **4,499.7** |
| **Híbrido (X25519+ML-KEM-768)** | **KeyGen** | 300 | **0.2501** | **0.2500** | **0.2656** | **3,998.4** |
| **Híbrido (X25519+ML-KEM-768)** | **Encaps** | 300 | **0.1430** | **0.1383** | **0.1996** | **6,992.9** |
| **Híbrido (X25519+ML-KEM-768)** | **Decaps** | 300 | **0.2847** | **0.2826** | **0.2970** | **3,512.6** |
| Sobre Híbrido (1 KiB) | Encrypt | 300 | 0.2078 | 0.1686 | 0.3558 | 4,811.3 |
| Sobre Híbrido (1 KiB) | Decrypt | 300 | 0.3777 | 0.3266 | 0.5687 | 2,647.7 |
| Sobre Híbrido (1 MiB) | Encrypt | 30 | 1.0894 | 1.0471 | 1.4656 | 918.0 |
| Sobre Híbrido (1 MiB) | Decrypt | 30 | 1.0545 | 1.0187 | 1.3196 | 948.3 |

### Comparación de tamaños

| Esquema | Clave Pública (B) | Ciphertext / Overhead (B) | Secreto Compartido (B) | Resistente a Cuántica |
| :--- | ---: | ---: | ---: | :---: |
| X25519 | 32 | 32 | 32 | No |
| RSA-3072 (SPKI/OAEP) | 422 | 384 | 32 | No |
| ML-KEM-768 (FIPS 203) | 1,184 | 1,088 | 32 | Sí |
| Híbrido KEM (X25519+ML-KEM-768) | 1,216 | 1,120 | 32 | Sí |
| **Sobre Híbrido (`PQCH` v1, AAD=0)** | **1,216** | **1,169** | **32** | **Sí** |

**Lo más interesante:** encapsular en modo híbrido (`X25519 + ML-KEM-768`) toma apenas **~0.14 ms** (~7,000 ops/seg), genera llaves **>700 veces más rápido que RSA-3072** y desencapsula **3.3 veces más rápido**, agregando solo **1,169 bytes** fijos al archivo.

---

## Uso con Docker

Imagen multi-etapa liviana con usuario sin privilegios (`pqcuser`):

```bash
docker build -t mlkem768-hybrid-crypto .
docker run --rm mlkem768-hybrid-crypto benchmark --iterations 50
```

Para generar claves o cifrar archivos montando una carpeta local:

```bash
docker run --rm -v "$(pwd)/work:/work" mlkem768-hybrid-crypto \
  keygen --out-dir /work/keys --name servicio
```

---

## Pruebas y control de calidad

Las **41 pruebas** corren operaciones criptográficas 100% reales:

```bash
pytest -v                               # Tamaños FIPS 203, rechazo implícito, manipulación y CLI E2E
ruff check src tests benchmarks         # Linting + reglas de seguridad (Bandit)
ruff format --check src tests benchmarks
mypy src tests benchmarks               # Tipado estático en modo estricto
```

---

## Modelo de amenazas y alcance

- **Qué protege:** confidencialidad e integridad frente a atacantes clásicos y cuánticos (*Harvest Now, Decrypt Later*), alteración de encabezados o ciphertexts, sustitución de claves y ataques de oráculo de desencapsulación (IND-CCA2).
- **Qué queda fuera de alcance (no es el objetivo de este toolkit):**
  - *Autenticación del emisor (firmas digitales):* el cifrado por sobre es de emisor anónimo (cualquiera con la clave pública puede cifrar). Si necesitas probar quién envió el archivo, combínalo con firmas híbridas (por ejemplo, **ML-DSA-65 + Ed25519**).
  - *Streaming para archivos de varios GB:* el cifrado ocurre en memoria en una sola llamada AES-256-GCM (ideal hasta decenas de MiB). Para archivos gigantes conviene usar cifrado por bloques (*chunked AEAD* / `STREAM`).
  - *Protección de claves privadas en reposo:* los archivos `.key.json` guardan la clave con permisos `0600`; en entornos productivos reales conviene envolverlas con un KMS/HSM o derivación con contraseña (Argon2id).

---

## Estructura del proyecto

```text
mlkem768-hybrid-crypto/
├── .github/
│   └── workflows/
│       └── ci.yml                   # Pipeline CI: ruff, mypy (strict), pytest y CLI
├── benchmarks/
│   └── compare_kem.py               # Comparativa X25519 vs RSA-3072 vs ML-KEM-768 vs Híbrido
├── docs/
│   └── assets/
│       └── mlkem768-infografia.jpg  # Infografía técnica de ML-KEM-768
├── src/
│   └── pqc_hybrid/
│       ├── __init__.py              # Exportaciones públicas del SDK
│       ├── kem.py                   # Abstracción ML-KEM-768 (cryptography / liboqs / kyber-py)
│       ├── hybrid.py                # Combinador X25519 + ML-KEM-768 + HKDF-SHA256
│       ├── envelope.py              # Sobre binario PQCH v1 + AES-256-GCM
│       └── cli.py                   # CLI `pqc-hybrid` (keygen, encrypt, decrypt, inspect, benchmark)
├── tests/
│   ├── test_fips203_sizes.py        # Tamaños oficiales NIST FIPS 203 y validaciones de borde
│   ├── test_implicit_rejection.py   # Rechazo implícito determinista J(z || c) + fallo AEAD
│   └── test_hybrid_roundtrip.py     # Roundtrip, pruebas de manipulación por campo y CLI E2E
├── .gitignore
├── Dockerfile
├── LICENSE
├── pyproject.toml
└── README.md
```

---

## Estándares y referencias

- **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* (agosto de 2024).
- **RFC 7748** — *Elliptic Curves for Security (X25519)*.
- **RFC 5869** — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
- **NIST SP 800-38D** — *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*.
- **IETF `draft-irtf-cfrg-hybrid-kems` / X-Wing** — *Hybrid Key Encapsulation Mechanisms with Transcript Binding*.

## Licencia

Distribuido bajo la [Licencia MIT](LICENSE).
