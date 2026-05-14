#!/usr/bin/env python3
"""
Approach B: AEAD-framed file sender over plain TCP (no TLS).
Each logical frame is authenticated with ChaCha20-Poly1305; unique nonces are never reused
with the same key (12-byte nonce: 4 random session bytes + 8-byte monotonic counter).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HOST = "127.0.0.1"
PORT = 9444

FRAME_MANIFEST = 0x01
FRAME_DATA = 0x02
FRAME_FINAL_HASH = 0x03
FRAME_END = 0x04

NONCE_SIZE = 12
KEY_LEN = 32
WIRE_LEN_FIELD = 4
PLAIN_HEADER = struct.Struct("!BqI")


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


def _default_psk_path() -> Path:
    return _script_dir() / "keys" / "shared.key"


def _load_psk() -> bytes:
    p = os.environ.get("PSK_FILE")
    path = Path(p).resolve() if p else _default_psk_path()
    if not path.is_file():
        raise FileNotFoundError(f"PSK file missing: {path}")
    key = path.read_bytes()
    if len(key) != KEY_LEN:
        raise ValueError(f"PSK must be {KEY_LEN} bytes, got {len(key)}")
    return key


class NonceFactory:
    """12-byte nonces: 4-byte random prefix + 8-byte big-endian counter (unique per session)."""

    def __init__(self) -> None:
        self._prefix = os.urandom(4)
        self._counter = 0

    def next(self) -> bytes:
        self._counter += 1
        if self._counter > 0xFFFFFFFFFFFFFFFF:
            raise RuntimeError("nonce counter exhausted")
        return self._prefix + struct.pack("!Q", self._counter)


def _seal(cipher: ChaCha20Poly1305, nonce: bytes, ftype: int, chunk_index: int, payload: bytes) -> bytes:
    if len(nonce) != NONCE_SIZE:
        raise ValueError("bad nonce size")
    header = PLAIN_HEADER.pack(ftype, chunk_index, len(payload))
    plain = header + payload
    ct = cipher.encrypt(nonce, plain, None)
    return nonce + ct


def _send_frame(sock: socket.socket, blob: bytes) -> None:
    sock.sendall(struct.pack("!I", len(blob)) + blob)


def _sha256_stream(path: Path, chunk: int) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
            total += len(b)
    return total, h.hexdigest()


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: sender_b.py <file>", file=sys.stderr)
        return 1

    src = Path(sys.argv[1]).resolve()
    if not src.is_file():
        print(f"error: not a file: {src}", file=sys.stderr)
        return 1

    try:
        psk = _load_psk()
    except Exception as e:
        print(f"[B] configuration error: {e}", file=sys.stderr, flush=True)
        return 1

    chunk_size = 1024 * 1024
    filesize, sha_hex = _sha256_stream(src, chunk_size)
    session_id = secrets.token_hex(16)
    ts = datetime.now(timezone.utc).isoformat()
    manifest = {
        "session_id": session_id,
        "timestamp": ts,
        "filename": src.name,
        "filesize": filesize,
        "chunk_size": chunk_size,
        "expected_sha256": sha_hex,
    }
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")

    cipher = ChaCha20Poly1305(psk)
    nonces = NonceFactory()

    with socket.create_connection((HOST, PORT), timeout=30) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        blob = _seal(cipher, nonces.next(), FRAME_MANIFEST, 0, manifest_bytes)
        _send_frame(sock, blob)

        sent = 0
        idx = 1
        t0 = time.monotonic()
        with open(src, "rb") as f:
            while True:
                data = f.read(chunk_size)
                if not data:
                    break
                blob = _seal(cipher, nonces.next(), FRAME_DATA, idx, data)
                _send_frame(sock, blob)
                sent += len(data)
                idx += 1
                now = time.monotonic()
                dt = max(now - t0, 1e-9)
                mb_s = (sent / 1_000_000) / dt
                pct = 100.0 * sent / filesize if filesize else 100.0
                print(
                    f"[B] progress {sent}/{filesize} bytes ({pct:.2f}%) "
                    f"throughput {mb_s:.2f} MB/s",
                    flush=True,
                )

        if sent != filesize:
            print("[B] internal error: sent bytes mismatch", file=sys.stderr, flush=True)
            return 2

        # Reuse streaming hash result — avoid a second 4 GB pass over the file.
        final_digest = bytes.fromhex(sha_hex)

        blob = _seal(cipher, nonces.next(), FRAME_FINAL_HASH, idx, final_digest)
        _send_frame(sock, blob)
        blob = _seal(cipher, nonces.next(), FRAME_END, idx + 1, b"")
        _send_frame(sock, blob)

    print("[B] sender finished after END frame", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
