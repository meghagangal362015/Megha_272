#!/usr/bin/env python3
"""Stream-write a sparse or filled test file without loading it into memory."""
from __future__ import annotations

import argparse
import os
import sys

# 1 MiB default chunk for disk writes
DEFAULT_CHUNK = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a large test file by streaming writes.")
    parser.add_argument("output", help="Output file path")
    parser.add_argument("--gb", type=float, default=4.0, help="Approximate size in GiB (default: 4)")
    parser.add_argument(
        "--sparse",
        action="store_true",
        help="Seek to size-1 and write one byte (fast on some filesystems; not all graders may want sparse)",
    )
    args = parser.parse_args()

    target = int(args.gb * (1024**3))
    if target <= 0:
        print("error: size must be positive", file=sys.stderr)
        return 1

    chunk = bytearray(DEFAULT_CHUNK)

    try:
        if args.sparse:
            with open(args.output, "wb") as f:
                f.seek(target - 1)
                f.write(b"\x00")
        else:
            with open(args.output, "wb", buffering=0) as f:
                written = 0
                while written < target:
                    n = min(len(chunk), target - written)
                    f.write(chunk[:n])
                    written += n
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(f"wrote {target} bytes to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
