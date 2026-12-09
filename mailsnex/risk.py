# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Scala di pericolosità, la stessa di DroidSnex / PCSnex: da 0 (bianco) a 5 (viola).

In EmailSnex si usa per i server del percorso (hop) e per l'email nel suo complesso:
il livello viene dai punti degli indicatori (vedi indicators.py), tagliato a 5.

    0 bianco · 1 giallo · 2 arancio · 3 rosso · 4 fucsia · 5 viola
"""
from __future__ import annotations

COLORS = ("#e2e8f0", "#facc15", "#fb923c", "#f87171", "#e879f9", "#a78bfa")
NAMES = ("bianco", "giallo", "arancio", "rosso", "fucsia", "viola")
MAX = len(COLORS) - 1
# giudizio a parole del livello complessivo dell'email
VERDICTS = ("nessun segnale", "pochi segnali", "attenzione", "sospetta", "molto sospetta", "pericolosa")


def color_of(level: int) -> str:
    return COLORS[max(0, min(MAX, int(level or 0)))]


def level_of(points: int) -> int:
    """Punti degli indicatori -> livello 0..5 (scala un po' compressa: 0, 1-2, 3-4, 5-7, 8-11, 12+)."""
    for lvl, top in enumerate((0, 2, 4, 7, 11)):
        if points <= top:
            return lvl
    return MAX


BANDS = ((0, 0), (1, 2), (3, 4), (5, 7), (8, 11), (12, None))   # punti -> livello 0..5, vedi level_of


def band_text(level: int) -> str:
    from .i18n import tr
    lo, hi = BANDS[max(0, min(MAX, level))]
    return tr("{a}+ punti", a=lo) if hi is None else (tr("{a} punti", a=lo) if lo == hi else tr("{a}–{b} punti", a=lo, b=hi))
