"""Entrypoint for `python -m mailcheck`."""

from __future__ import annotations

import sys

from mailcheck.cli import main

if __name__ == "__main__":
    sys.exit(main())
