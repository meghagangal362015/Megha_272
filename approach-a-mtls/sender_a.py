#!/usr/bin/env python3
"""
Approach A: Mutual TLS file sender.
Streams file from disk; sends JSON metadata (with SHA-256) then raw bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

HOST = "127.0.0.1"
PORT = 9443
METADATA_LEN_FIELD = 4
DEFAULT_CHUNK = 1024 * 1024


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


def _certs_dir() -> Path:
    return Path(os.environ.get("MTLS_CERT_DIR", str(_script_dir() / "certs")))


def _apply_tls_version_bounds(ctx: ssl.SSLContext) -> None:
    if os.environ.get("MTLS_FORCE_TLS12") == "1":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    elif hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1_3"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED


def _build_client_ssl_context() -> ssl.SSLContext:
    certs = _certs_dir()
    client_cert = os.environ.get("MTLS_CLIENT_CERT", str(certs / "sender.crt"))
    client_key = os.environ.get("MTLS_CLIENT_KEY", str(certs / "sender.key"))
    peer_ca = os.environ.get("MTLS_PEER_CA", str(certs / "receiver.crt"))

    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=peer_ca)
    _apply_tls_version_bounds(ctx)

    ctx.load_cert_chain(client_cert, client_key)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False  # connect to IP; server cert validated against CA file (receiver.crt)

    return ctx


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
        print("usage: sender_a.py <file>", file=sys.stderr)
        return 1

    src = Path(sys.argv[1]).resolve()
    if not src.is_file():
        print(f"error: not a file: {src}", file=sys.stderr)
        return 1

    chunk = DEFAULT_CHUNK
    filesize, sha_hex = _sha256_stream(src, chunk)
    meta = {
        "filename": src.name,
        "filesize": filesize,
        "sha256": sha_hex,
        "chunk_size": chunk,
    }
    meta_bytes = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    payload = struct.pack("!I", len(meta_bytes)) + meta_bytes

    ctx = _build_client_ssl_context()
    with socket.create_connection((HOST, PORT), timeout=30) as plain:
        plain.settimeout(None)  # connect timeout only; transfer may take a long time
        plain.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(plain, server_hostname="localhost") as tls:
            tls.sendall(payload)
            sent = 0
            t0 = time.monotonic()
            with open(src, "rb") as f:
                while True:
                    data = f.read(chunk)
                    if not data:
                        break
                    tls.sendall(data)
                    sent += len(data)
                    now = time.monotonic()
                    dt = max(now - t0, 1e-9)
                    mb_s = (sent / 1_000_000) / dt
                    pct = 100.0 * sent / filesize if filesize else 100.0
                    print(
                        f"[A] progress {sent}/{filesize} bytes ({pct:.2f}%) "
                        f"throughput {mb_s:.2f} MB/s",
                        flush=True,
                    )
            # TLS close_notify + orderly TCP half-close so the receiver can drain the last chunk
            # without seeing ECONNRESET on fast loopback.
            try:
                tls.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    print("[A] sender finished after streaming payload", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
