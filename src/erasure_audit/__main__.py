# SPDX-License-Identifier: MIT
"""Module entrypoint for `python3 -m erasure_audit`."""

from __future__ import annotations

import sys

from erasure_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
