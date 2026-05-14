#!/usr/bin/env python3
"""Generate a 32-byte PSK for Approach B and write to approach-b-envelope/keys/shared.key."""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Project-relative default output (no secrets embedded in code paths as literals in app logic)
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_KEY_PATH = SCRIPT_DIR.parent / "approach-b-envelope" / "keys" / "shared.key"


def main() -> int:
    out = Path(os.environ.get("PSK_OUT", str(DEFAULT_KEY_PATH))).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    try:
        out.write_bytes(key)
        os.chmod(out, 0o600)
    except OSError as e:
        print(f"error: could not write PSK: {e}", file=sys.stderr)
        return 1
    print(f"wrote 32-byte PSK to {out}")
    print("Set PSK_FILE for receivers/senders, or rely on default keys/shared.key next to approach-b.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
