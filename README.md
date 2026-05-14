# CMPE 272 — Secure Large-File Transfer (Python)

Two streaming designs for moving a **4 GB-class file** over a **public network** (demo uses localhost) with **SHA-256 end-to-end verification**, **fail-closed temp files** (`.tmp` → rename only after verification), **no whole-file memory loads**, **no hardcoded secrets**, and **well-reviewed cryptography** only.

| Approach | Transport | Trust / keys | Library highlights |
|----------|-------------|--------------|--------------------|
| **A** (`approach-a-mtls/`) | Mutual TLS (TLS 1.3 when the runtime supports it) | Self-signed peer certs as trust anchors | `ssl` (stdlib) |
| **B** (`approach-b-envelope/`) | Plain TCP + AEAD frames | 32-byte PSK from env or file | `cryptography` ChaCha20-Poly1305 |

Progress lines report **MB/s** using decimal megabytes (**1 MB = 1,000,000 bytes**) per elapsed wall time.

## Prerequisites

- **Python 3.10+**
- **OpenSSL** CLI (for `generate_certs.sh`)

## Install

```bash
cd cmpe272-secure-transfer
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Generate a 4 GB test file (streaming)

```bash
python3 scripts/generate_test_file.py test_4gb.bin --gb 4
```

## SHA-256 verification (streaming)

```bash
python3 scripts/sha256_file.py test_4gb.bin
```

## Generate mTLS certificates (Approach A)

```bash
bash scripts/generate_certs.sh
```

Creates `approach-a-mtls/certs/receiver.{crt,key}`, `sender.{crt,key}`.

## Generate PSK for Approach B

```bash
python3 scripts/generate_psk.py
```

Writes `approach-b-envelope/keys/shared.key` (32 random bytes, mode `0600`). Override destination with `PSK_OUT=/path/to/key` if needed.

## Run Approach A (mTLS)

Terminal 1 — receiver (TLS server on `127.0.0.1:9443`):

```bash
python3 approach-a-mtls/receiver_a.py
```

Terminal 2 — sender:

```bash
python3 approach-a-mtls/sender_a.py test_4gb.bin
```

The receiver streams to **`received_a_<basename>.tmp`** (for metadata `filename` like `demo.bin` → `received_a_demo.bin`), verifies SHA-256 against the metadata hash, then **renames** to **`received_a_<basename>`** only on success. On any failure it **deletes** the temp file. The **sender’s source file is never overwritten** when sender and receiver share the same working directory.

## Run Approach B (AEAD envelope, no TLS)

Terminal 1 — receiver (plain TCP on `127.0.0.1:9444`):

```bash
python3 approach-b-envelope/receiver_b.py
```

Terminal 2 — sender (reads PSK from `PSK_FILE` or `approach-b-envelope/keys/shared.key`):

```bash
python3 approach-b-envelope/sender_b.py test_4gb.bin
```

The receiver writes **`received_b_<basename>`** (e.g. `received_b_test_4gb.bin`) via the same `.tmp` then rename pattern; the **source file is not overwritten** when both sides use the same directory.

Optional:

```bash
export PSK_FILE="$(pwd)/approach-b-envelope/keys/shared.key"
```

## Demo checklist

- [ ] Create venv and `pip install -r requirements.txt`
- [ ] `bash scripts/generate_certs.sh` and `python3 scripts/generate_psk.py`
- [ ] (Optional for quick demo) `python3 scripts/generate_test_file.py demo.bin --gb 0.001` or full `test_4gb.bin --gb 4`
- [ ] `python3 scripts/sha256_file.py <file>` and record digest
- [ ] Run **Approach A** receiver then sender; confirm receiver prints verified SHA-256 and **`received_a_<file>`** exists (e.g. `received_a_demo.bin`)
- [ ] `python3 scripts/sha256_file.py received_a_demo.bin` (or `received_a_test_4gb.bin`) matches the original file digest
- [ ] Run **Approach B** receiver then sender; confirm **`received_b_<file>`** and matching hash
- [ ] Induce failures (wrong cert, wrong PSK, interrupt) and confirm **no** final file or corrupted rename — see `TESTING.md`

## Environment variables (optional)

| Variable | Used by | Purpose |
|----------|---------|---------|
| `OUTPUT_DIR` | A, B | Directory for received output (default: current working directory) |
| `RECEIVED_PREFIX_A` | A | Prefix for saved file (default: `received_a_` → `demo.bin` becomes `received_a_demo.bin`) |
| `RECEIVED_PREFIX_B` | B | Prefix for saved file (default: `received_b_`) |
| `MTLS_CERT_DIR` | A | Directory containing `receiver.crt`, `receiver.key`, `sender.crt`, `sender.key` |
| `MTLS_SERVER_CERT`, `MTLS_SERVER_KEY`, `MTLS_PEER_CA` | A (receiver) | Override server chain and client trust anchor |
| `MTLS_CLIENT_CERT`, `MTLS_CLIENT_KEY`, `MTLS_PEER_CA` | A (sender) | Override client chain and server trust anchor |
| `MTLS_FORCE_TLS12` | A | Set to `1` to allow TLS 1.2 if TLS 1.3 fails on your OpenSSL/LibreSSL build |
| `PSK_FILE` | B | Path to 32-byte PSK file |
| `PSK_OUT` | `generate_psk.py` | Output path for new PSK |

## Project layout

```
cmpe272-secure-transfer/
├── approach-a-mtls/
│   ├── receiver_a.py
│   ├── sender_a.py
│   └── certs/          # populated by generate_certs.sh
├── approach-b-envelope/
│   ├── receiver_b.py
│   ├── sender_b.py
│   └── keys/           # shared.key from generate_psk.py
├── scripts/
├── README.md
├── DESIGN.md
├── AI_NOTES.md
├── TESTING.md
└── requirements.txt
```

## Safety notes

- **No TLS on Approach B by design** — confidentiality and integrity come from **ChaCha20-Poly1305** on every frame. Protect the PSK as you would a symmetric root of trust.
- **Path safety**: receivers only accept **basename** filenames from metadata/manifests (no `../` escapes).
- **Fail closed**: failed transfers delete `*.tmp` where applicable; no “success” is printed without verification.
