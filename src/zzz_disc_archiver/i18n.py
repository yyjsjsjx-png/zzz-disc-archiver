"""Chinese and English strings for the command line."""

from __future__ import annotations

import ctypes
import locale
import os

def _system_language() -> str:
    if os.name == "nt":
        return "zh" if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 4 else "en"
    name = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG")
    if not name:
        name = locale.getlocale()[0] or ""
    return "zh" if name.casefold().startswith(("zh", "chinese")) else "en"


_language = _system_language()


def set_language(language: str | None = None) -> None:
    global _language
    _language = language or _system_language()


def language() -> str:
    return _language


def t(zh: str, en: str) -> str:
    return zh if _language == "zh" else en
