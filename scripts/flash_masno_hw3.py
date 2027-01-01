#!/usr/bin/env python3
"""CLI entrypoint for safe Masno HW3 wireless CarPlay box OTA flashing & stock rollback."""

from __future__ import annotations

import pathlib
import sys

REPO_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(REPO_SRC) not in sys.path:
    sys.path.insert(0, str(REPO_SRC))

from dualscreen_bridge.masno_hw3_ota_flasher import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
