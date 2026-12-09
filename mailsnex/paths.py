# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Dove stanno le cose: risorse incluse (sola lettura) e file di lavoro (scrivibili).

Da sorgente tutto sta nella cartella del progetto: codice, data/, captures/, config.json. Nell'eseguibile
Windows (PyInstaller in cartella, vedi tools/build_exe.py) il codice e le risorse incluse (assets,
licenze) stanno in dist/EmailSnex/_internal/: lì non si salva niente. I file di lavoro vanno accanto
all'eseguibile (EmailSnex.exe) e, se quella cartella non e' scrivibile (es. Programmi), in
%LOCALAPPDATA%\\EmailSnex.

    BUNDLE_DIR   risorse incluse: LICENSE, NOTICE, LICENSES/ (sola lettura)
    HOME_DIR     file di lavoro: data/, captures/, config.json
"""
from __future__ import annotations

import os
import sys

FROZEN = bool(getattr(sys, "frozen", False))
_PC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))          # cartella del progetto (da sorgente)

BUNDLE_DIR = getattr(sys, "_MEIPASS", None) or _PC


def _writable(d: str) -> bool:
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".mailsnex-write-test")
        with open(probe, "w") as f:
            f.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


def _home() -> str:
    if not FROZEN:
        return _PC
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    if _writable(exe_dir):
        return exe_dir
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "EmailSnex")


HOME_DIR = _home()

MANUAL_DIR = os.path.join(BUNDLE_DIR, "docs", "manual")


def manual_path(lang: str) -> str | None:
    """MANUAL.md nella lingua, altrimenti in inglese, altrimenti in italiano; None se non c'e' niente."""
    for code in (lang, "en", "it"):
        p = os.path.join(MANUAL_DIR, code or "", "MANUAL.md")
        if code and os.path.isfile(p):
            return p
    return None


DATA_DIR = os.path.join(HOME_DIR, "data")
CAPTURES_DIR = os.path.join(HOME_DIR, "captures")
CONFIG_FILE = os.path.join(HOME_DIR, "config.json")


def data_dirs() -> list[str]:
    """Dove cercare database e liste: solo data/ di EmailSnex (nessun dato preso da altri programmi)."""
    return [DATA_DIR]


def find_data(*names: str) -> str | None:
    """Il primo file trovato fra `names` nelle cartelle dati (es. dbip-city-lite.mmdb)."""
    for d in data_dirs():
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    return None


def find_data_dir(sub: str) -> str:
    """La cartella dati che contiene `sub` (es. "reputation"), o quella di EmailSnex."""
    for d in data_dirs():
        if os.path.isdir(os.path.join(d, sub)) and os.listdir(os.path.join(d, sub)):
            return d
    return DATA_DIR
