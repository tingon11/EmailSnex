# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Traduzioni dell'interfaccia.

I testi nel codice sono in italiano e passano da tr():

    tr("Connessioni")                       -> "Connections" in inglese
    tr("fidata: {d}", d="example.com")      -> segnaposto con str.format

Le traduzioni stanno in i18n_strings.py (una riga per testo, una colonna per lingua).
Se un testo non è tradotto si usa l'italiano.
"""
from __future__ import annotations

import re

from .i18n_strings import ORDER, STRINGS

LANGUAGES = {
    "it": "Italiano", "en": "English", "de": "Deutsch", "fr": "Français", "es": "Español",
    "nl": "Nederlands", "pl": "Polski", "el": "Ελληνικά", "sq": "Shqip",
}
_current = "it"


def set_language(code: str) -> None:
    global _current
    _current = code if code in LANGUAGES else "it"


def language() -> str:
    return _current


def tr(text: str, **kw) -> str:
    if _current != "it":
        row = STRINGS.get(text)
        if row:
            t = row[ORDER.index(_current)]
            if t:
                text = t
    return text.format(**kw) if kw else text


def tr_parts(text: str) -> str:
    """Traduce un testo composto da pezzi separati da "; " (motivi di SPF/DKIM/DMARC)."""
    if not text or _current == "it":
        return text
    if text in STRINGS:
        return tr(text)
    return "; ".join(_part(p) for p in text.split("; "))


# motivi con un valore dentro: (espressione, testo da tradurre con {a}/{b})
_PATTERNS = [(re.compile(rx), key) for rx, key in (
    (r"^chiave corta \((\d+) bit\)$", "chiave corta ({a} bit)"),
    (r"^(\S+) non pubblica un record DMARC: chiunque può spedire a suo nome senza conseguenze$",
     "{a} non pubblica un record DMARC: chiunque può spedire a suo nome senza conseguenze"),
    (r"^(\S+) non pubblica un record SPF$", "{a} non pubblica un record SPF"),
    (r"^tag mancanti: (.+)$", "tag mancanti: {a}"),
    (r"^algoritmo non supportato: (.+)$", "algoritmo non supportato: {a}"),
    (r"^chiave non valida: (.+)$", "chiave non valida: {a}"),
    (r"^istanza (\d+) incompleta$", "istanza {a} incompleta"),
    (r"^errore: (.+)$", "errore: {a}"),
    (r"^SPF pass ma per (\S+), non allineato a (\S+)$", "SPF pass ma per {a}, non allineato a {b}"),
    (r"^DKIM valido ma per (.+), non allineato$", "DKIM valido ma per {a}, non allineato"),
    # note di link e allegati (content.py)
    (r"^il testo mostra (\S+) ma porta a (\S+)$", "il testo mostra {a} ma porta a {b}"),
    (r"^doppia estensione \((.+)\)$", "doppia estensione ({a})"),
    (r"^tipo di file pericoloso \((.+)\)$", "tipo di file pericoloso ({a})"),
    (r"^documento Office che può contenere macro \((.+)\)$", "documento Office che può contenere macro ({a})"),
    (r"^archivio con file pericolosi: (.+)$", "archivio con file pericolosi: {a}"),
    (r"^dichiarato (\S+) ma è (.+)$", "dichiarato {a} ma è {b}"),
)]


def _part(p: str) -> str:
    if p in STRINGS:
        return tr(p)
    for rx, key in _PATTERNS:
        m = rx.match(p)
        if m and key in STRINGS:
            g = m.groups()
            return tr(key, **({"a": g[0]} if len(g) == 1 else {"a": g[0], "b": g[1]}))
    return p
