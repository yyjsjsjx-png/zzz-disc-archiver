"""Locations of bundled assets (works from source, wheels and PyInstaller builds)."""

from __future__ import annotations

import sys
from pathlib import Path

_PKG_DIR = Path(__file__).resolve().parent

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    # PyInstaller one-file: data is unpacked to sys._MEIPASS/zzz_disc_archiver/assets
    ASSETS_DIR = Path(sys._MEIPASS) / "zzz_disc_archiver" / "assets"  # type: ignore[attr-defined]
else:
    ASSETS_DIR = _PKG_DIR / "assets"

PROFILES_DIR = ASSETS_DIR / "profiles"
DEFAULT_PROFILE = "zzz-3.4"
