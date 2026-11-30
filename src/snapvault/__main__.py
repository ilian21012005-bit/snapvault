"""Module entry point for ``python3 -m snapvault``."""

from __future__ import annotations

import sys

from snapvault.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
