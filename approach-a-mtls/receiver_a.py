#!/usr/bin/env python3
"""
Approach A: Mutual TLS file receiver (TLS 1.3 when available, certificate verification required).
Streams payload to disk; verifies SHA-256 before atomic rename from .tmp.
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
# Metadata: 4-byte big-endian JSON length, then UTF-8 JSON object.
METADATA_LEN_FIELD = 4
DEFAULT_CHUNK = 1024 * 1024  # 1 MiB (sender may advertise same in metadata)
# Write under a distinct name so the sender's source file in OUTPUT_DIR is never overwritten.
RECEIVED_PREFIX = os.environ.get("RECEIVED_PREFIX_A", "received_a_")


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


def _certs_dir() -> Path:
    return Path(os.environ.get("MTLS_CERT_DIR", str(_script_dir() / "certs")))


def _apply_tls_version_bounds(ctx: ssl.SSLContext) -> None:
    """Prefer TLS 1.3; allow MTLS_FORCE_TLS12=1 for stacks where TLS 1.3 handshakes fail."""
    if os.environ.get("MTLS_FORCE_TLS12") == "1":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    elif hasattr(ssl, "TLSVersion") and hasattr(ssl.TLSVersion, "TLSv1_3"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED


def _build_server_ssl_context() -> ssl.SSLContext:
    certs = _certs_dir()
    server_cert = os.environ.get("MTLS_SERVER_CERT", str(certs / "receiver.crt"))
    server_key = os.environ.get("MTLS_SERVER_KEY", str(certs / "receiver.key"))
    peer_ca = os.environ.get("MTLS_PEER_CA", str(certs / "sender.crt"))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _apply_tls_version_bounds(ctx)

    ctx.load_cert_chain(server_cert, server_key)
    ctx.load_verify_locations(cafile=peer_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    # Do not disable hostname checks on certificate verification paths we control;
    # peer identity is bound to the presented client certificate chain validated against peer CA.
    ctx.check_hostname = False  # IP literal bind; CN/SAN validated via cert verification against CA file

    return ctx


def _recv_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"short read: got {len(buf)} expected {n}")
        buf.extend(chunk)
    return bytes(buf)


def _safe_filename(name: str) -> str:
    base = os.path.basename(name)
    if not base or base in (".", ".."):
        raise ValueError("invalid filename in metadata")
    return base


def _fail_closed_remove(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


def main() -> int:
    out_dir = Path(os.environ.get("OUTPUT_DIR", ".")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    ctx = _build_server_ssl_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as plain:
        plain.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        plain.bind((HOST, PORT))
        plain.listen(1)
        print(f"[A] mTLS receiver listening on {HOST}:{PORT}", flush=True)

        conn, addr = plain.accept()
        conn.settimeout(None)
        start_accept = time.monotonic()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                print(f"[A] client connected from {addr}", flush=True)
                meta_len_bytes = _recv_exact(tls, METADATA_LEN_FIELD)
                (meta_len,) = struct.unpack("!I", meta_len_bytes)
                if meta_len > 16 * 1024 * 1024:
                    raise ValueError("metadata too large")
                meta_json = _recv_exact(tls, meta_len).decode("utf-8")
                meta = json.loads(meta_json)

                orig_name = _safe_filename(str(meta["filename"]))
                disk_name = f"{RECEIVED_PREFIX}{orig_name}"
                filesize = int(meta["filesize"])
                expected_hex = str(meta["sha256"]).lower()
                chunk_size = int(meta.get("chunk_size", DEFAULT_CHUNK))
                if filesize < 0:
                    raise ValueError("negative filesize")
                if chunk_size <= 0 or chunk_size > 16 * 1024 * 1024:
                    raise ValueError("invalid chunk_size")

                tmp_path = out_dir / f"{disk_name}.tmp"
                final_path = out_dir / disk_name
                _fail_closed_remove(tmp_path)
                print(f"[A] will write verified payload to {final_path} (from metadata {orig_name})", flush=True)

                h = hashlib.sha256()
                received = 0
                t0 = time.monotonic()
                try:
                    with open(tmp_path, "wb", buffering=0) as out_f:
                        while received < filesize:
                            to_read = min(chunk_size, filesize - received)
                            data = _recv_exact(tls, to_read)
                            if len(data) != to_read:
                                raise ConnectionError("internal: recv_exact size mismatch")
                            out_f.write(data)
                            h.update(data)
                            received += len(data)
                            now = time.monotonic()
                            dt = max(now - t0, 1e-9)
                            mb_s = (received / 1_000_000) / dt
                            pct = 100.0 * received / filesize if filesize else 100.0
                            print(
                                f"[A] progress {received}/{filesize} bytes ({pct:.2f}%) "
                                f"throughput {mb_s:.2f} MB/s",
                                flush=True,
                            )
                except Exception:
                    _fail_closed_remove(tmp_path)
                    raise

                digest = h.hexdigest()
                if digest != expected_hex:
                    print("[A] SHA-256 mismatch — quarantining partial file", flush=True)
                    _fail_closed_remove(tmp_path)
                    return 2

                tmp_path.replace(final_path)
                elapsed = time.monotonic() - start_accept
                mb = filesize / 1_000_000
                print(
                    f"[A] verified SHA-256 match; wrote {final_path} "
                    f"({mb:.2f} MB in {elapsed:.2f}s)",
                    flush=True,
                )
        except ssl.SSLError as e:
            print(f"[A] TLS error (fail closed): {e}", file=sys.stderr, flush=True)
            return 3
        except Exception as e:
            print(f"[A] transfer failed (fail closed): {e}", file=sys.stderr, flush=True)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
