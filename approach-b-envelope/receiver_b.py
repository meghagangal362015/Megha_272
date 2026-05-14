#!/usr/bin/env python3
"""
Approach B: AEAD-framed file receiver over plain TCP (no TLS).
Uses ChaCha20-Poly1305 (RFC 8439) from the cryptography package — an AEAD construction
with built-in integrity; tags are verified before any plaintext is acted on.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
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
# Plaintext frame: 1 byte type + 8 byte chunk index + 4 byte payload length + payload
PLAIN_HEADER = struct.Struct("!BqI")

# Distinct on-disk name so the sender's source file in OUTPUT_DIR is never overwritten.
RECEIVED_PREFIX = os.environ.get("RECEIVED_PREFIX_B", "received_b_")


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


def _default_psk_path() -> Path:
    return _script_dir() / "keys" / "shared.key"


def _load_psk() -> bytes:
    p = os.environ.get("PSK_FILE")
    path = Path(p).resolve() if p else _default_psk_path()
    if not path.is_file():
        raise FileNotFoundError(f"PSK file missing: {path} (set PSK_FILE or run scripts/generate_psk.py)")
    key = path.read_bytes()
    if len(key) != KEY_LEN:
        raise ValueError(f"PSK must be {KEY_LEN} bytes, got {len(key)}")
    return key


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"short read: got {len(buf)} expected {n}")
        buf.extend(chunk)
    return bytes(buf)


def _decrypt_frame(cipher: ChaCha20Poly1305, wire: bytes) -> tuple[int, int, bytes]:
    if len(wire) < NONCE_SIZE + 16:
        raise ValueError("truncated sealed frame")
    nonce, ct = wire[:NONCE_SIZE], wire[NONCE_SIZE:]
    plain = cipher.decrypt(nonce, ct, None)
    if len(plain) < PLAIN_HEADER.size:
        raise ValueError("truncated plaintext frame")
    ftype, chunk_index, plen = PLAIN_HEADER.unpack_from(plain)
    payload = plain[PLAIN_HEADER.size :]
    if len(payload) != plen:
        raise ValueError("plaintext length mismatch")
    return ftype, chunk_index, payload


def _fail_closed_remove(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


def _safe_filename(name: str) -> str:
    base = os.path.basename(name)
    if not base or base in (".", ".."):
        raise ValueError("invalid filename in manifest")
    return base


def main() -> int:
    out_dir = Path(os.environ.get("OUTPUT_DIR", ".")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        psk = _load_psk()
    except Exception as e:
        print(f"[B] configuration error: {e}", file=sys.stderr, flush=True)
        return 1

    cipher = ChaCha20Poly1305(psk)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen(1)
        print(f"[B] envelope receiver listening on {HOST}:{PORT} (plain TCP + AEAD)", flush=True)

        conn, addr = srv.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tmp_path: Path | None = None
        orig_name: str | None = None
        disk_name: str | None = None
        expected_size = 0
        chunk_size = 0
        expected_hex: str | None = None
        h = hashlib.sha256()
        written = 0
        state = "need_manifest"
        next_data_index = 1
        t0 = time.monotonic()
        out_f = None

        try:
            print(f"[B] peer connected from {addr}", flush=True)
            while True:
                len_bytes = _recv_exact(conn, WIRE_LEN_FIELD)
                (sealed_len,) = struct.unpack("!I", len_bytes)
                if sealed_len > 256 * 1024 * 1024:
                    raise ValueError("frame too large")
                sealed = _recv_exact(conn, sealed_len)
                try:
                    ftype, chunk_index, payload = _decrypt_frame(cipher, sealed)
                except InvalidTag:
                    raise RuntimeError("AEAD verification failed (tampered ciphertext or wrong PSK)") from None

                if state == "need_manifest":
                    if ftype != FRAME_MANIFEST or chunk_index != 0:
                        raise RuntimeError("first frame must be MANIFEST with chunk_index 0")
                    manifest = json.loads(payload.decode("utf-8"))
                    orig_name = _safe_filename(str(manifest["filename"]))
                    disk_name = f"{RECEIVED_PREFIX}{orig_name}"
                    expected_size = int(manifest["filesize"])
                    chunk_size = int(manifest["chunk_size"])
                    expected_hex = str(manifest["expected_sha256"]).lower()
                    if expected_size < 0 or chunk_size <= 0 or chunk_size > 16 * 1024 * 1024:
                        raise ValueError("invalid manifest size fields")
                    tmp_path = out_dir / f"{disk_name}.tmp"
                    _fail_closed_remove(tmp_path)
                    out_f = open(tmp_path, "wb", buffering=0)
                    state = "data"
                    t0 = time.monotonic()
                    print(
                        f"[B] manifest ok session_id={manifest.get('session_id')} "
                        f"metadata_file={orig_name} -> {disk_name}",
                        flush=True,
                    )
                    continue

                if state == "data":
                    if ftype == FRAME_DATA:
                        if chunk_index != next_data_index:
                            raise RuntimeError(f"unexpected DATA chunk_index {chunk_index} (want {next_data_index})")
                        next_data_index += 1
                        if out_f is None:
                            raise RuntimeError("internal: output file not opened")
                        if len(payload) > chunk_size:
                            raise RuntimeError("DATA payload exceeds manifest chunk_size")
                        out_f.write(payload)
                        h.update(payload)
                        written += len(payload)
                        now = time.monotonic()
                        dt = max(now - t0, 1e-9)
                        mb_s = (written / 1_000_000) / dt
                        pct = 100.0 * written / expected_size if expected_size else 100.0
                        print(
                            f"[B] progress {written}/{expected_size} bytes ({pct:.2f}%) "
                            f"throughput {mb_s:.2f} MB/s",
                            flush=True,
                        )
                        continue
                    if ftype == FRAME_FINAL_HASH:
                        if out_f is not None:
                            out_f.close()
                            out_f = None
                        if written != expected_size:
                            raise RuntimeError("FINAL_HASH before full byte count")
                        if len(payload) != 32:
                            raise RuntimeError("FINAL_HASH payload must be 32 bytes")
                        digest = h.digest()
                        if digest != payload:
                            raise RuntimeError("FINAL_HASH does not match streamed digest")
                        if digest.hex() != expected_hex:
                            raise RuntimeError("manifest hash does not match computed digest")
                        state = "need_end"
                        continue
                    raise RuntimeError(f"unexpected frame type {ftype} in data phase")

                if state == "need_end":
                    if ftype != FRAME_END:
                        raise RuntimeError("expected END frame")
                    break

            if disk_name is None:
                raise RuntimeError("internal: missing disk_name")
            final_path = out_dir / disk_name
            if tmp_path is None:
                raise RuntimeError("internal: missing tmp_path")
            tmp_path.replace(final_path)
            elapsed = time.monotonic() - t0
            print(
                f"[B] complete: verified AEAD tags + final hash; wrote {final_path} "
                f"({expected_size / 1_000_000:.2f} MB, last phase {elapsed:.2f}s)",
                flush=True,
            )
        except Exception as e:
            print(f"[B] transfer failed (fail closed): {e}", file=sys.stderr, flush=True)
            if out_f is not None:
                try:
                    out_f.close()
                except OSError:
                    pass
            if tmp_path is not None:
                _fail_closed_remove(tmp_path)
            return 1
        finally:
            if out_f is not None:
                try:
                    out_f.close()
                except OSError:
                    pass
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
