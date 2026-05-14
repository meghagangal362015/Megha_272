# Testing guide

All tests assume you are in `cmpe272-secure-transfer/` with the venv activated and dependencies installed.

## 1. Normal successful transfer

Create a small file (faster than 4 GB for iteration):

```bash
python3 scripts/generate_test_file.py small.bin --gb 0.001
python3 scripts/sha256_file.py small.bin
```

**Approach A**

```bash
bash scripts/generate_certs.sh
python3 approach-a-mtls/receiver_a.py &
python3 approach-a-mtls/sender_a.py small.bin
wait
python3 scripts/sha256_file.py small.bin
python3 scripts/sha256_file.py received_a_small.bin
```

Confirm the **first** digest (source `small.bin`) equals the **second** (`received_a_small.bin`) and the receiver logs a successful verification.

**Approach B**

```bash
python3 scripts/generate_psk.py
python3 approach-b-envelope/receiver_b.py &
python3 approach-b-envelope/sender_b.py small.bin
wait
python3 scripts/sha256_file.py small.bin
python3 scripts/sha256_file.py received_b_small.bin
```

Confirm the two digests match (`small.bin` vs `received_b_small.bin`).

## 2. Wrong certificate (Approach A)

With a valid receiver running, point the **sender** at the wrong trust anchor so server certificate verification fails:

```bash
python3 approach-a-mtls/receiver_a.py &
MTLS_PEER_CA=/etc/ssl/cert.pem python3 approach-a-mtls/sender_a.py small.bin || true
wait
```

Expected: **TLS handshake / verification error**; receiver may exit with a TLS error; **no** usable completed `small.bin` from that failed attempt (or overwrite only after a *successful* run).

## 3. Wrong PSK (Approach B)

Generate two different keys and run receiver with key A while sender uses key B:

```bash
python3 scripts/generate_psk.py
cp approach-b-envelope/keys/shared.key /tmp/psk_a.key
python3 scripts/generate_psk.py
cp approach-b-envelope/keys/shared.key /tmp/psk_b.key
```

Terminal 1:

```bash
PSK_FILE=/tmp/psk_a.key python3 approach-b-envelope/receiver_b.py
```

Terminal 2:

```bash
PSK_FILE=/tmp/psk_b.key python3 approach-b-envelope/sender_b.py small.bin
```

Expected: receiver reports **AEAD verification failure** (wrong PSK / tampered ciphertext) and **removes** `*.tmp`.

## 4. Interrupted transfer

Start a large (or full 4 GB) transfer and **kill** the sender mid-flight (`Ctrl+C` on the sender terminal). Expected:

- Receiver raises a **short read / connection** error.
- **`*.tmp` is deleted** (fail closed); final basename file is **not** atomically renamed from that partial attempt.

## 5. Tampered ciphertext (Approach B)

1. Start receiver on `127.0.0.1:9444`.
2. Instead of the real sender, use a trivial TCP client to send **random bytes** after connect, or patch a one-off script that opens a socket and writes garbage framed as random `sealed_len` blobs.

Expected: immediate **`InvalidTag` / AEAD verification failed** path; **temp file removed**.

For a more controlled lab exercise, you can also corrupt a single byte of `approach-b-envelope/sender_b.py` output in a local MITM proxy — the receiver should fail closed the same way.
