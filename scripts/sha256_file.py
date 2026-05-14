#!/usr/bin/env python3
"""Compute SHA-256 of a file by streaming; never loads whole file into memory."""
from __future__ import annotations

import argparse
import hashlib
import sys

CHUNK = 1024 * 1024


def main() -> int:
    parser = argparse.ArgumentParser(description="SHA-256 over file (streaming).")
    parser.add_argument("path", help="File to hash")
    args = parser.parse_args()

    h = hashlib.sha256()
    try:
        with open(args.path, "rb") as f:
            while True:
                b = f.read(CHUNK)
                if not b:
                    break
                h.update(b)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    digest = h.hexdigest()
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
