# EmailSnex — cronologia e anomalie temporali.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Tutte le date del messaggio in fila (Date, ogni Received, firme DKIM e ARC) e quello che non torna:

- passaggi molto distanti fra loro, date nel futuro rispetto a oggi, anni impossibili;
- giorno della settimana sbagliato nell'header Date (tipico degli header scritti a mano);
- lo stesso server che scrive fusi orari diversi nello stesso messaggio (Received inventati);
- fuso dell'header Date incoerente con il paese da cui è partita l'email (utile nelle truffe BEC).

Il controllo di base (data prima del passaggio precedente, Date nel futuro rispetto alla consegna,
molto tempo fra Date e primo invio) resta in indicators.py: qui non si ripete.
"""
from __future__ import annotations

import datetime as dt
import re

from .. import received as R
from ..domains import org_domain
from ..i18n import tr
from . import finding

# fusi possibili (ore, ora legale compresa) dei paesi più frequenti; gli altri si stimano dalla longitudine
TZ = {
    "IT": (1, 2), "SM": (1, 2), "VA": (1, 2), "FR": (1, 2), "DE": (1, 2), "ES": (0, 1, 2), "PT": (-1, 0, 1), "GB": (0, 1),
    "IE": (0, 1), "NL": (1, 2), "BE": (1, 2), "LU": (1, 2), "CH": (1, 2), "AT": (1, 2), "PL": (1, 2), "CZ": (1, 2),
    "SK": (1, 2), "HU": (1, 2), "SI": (1, 2), "HR": (1, 2), "RS": (1, 2), "BA": (1, 2), "ME": (1, 2), "AL": (1, 2),
    "MK": (1, 2), "XK": (1, 2), "GR": (2, 3), "BG": (2, 3), "RO": (2, 3), "MD": (2, 3), "UA": (2, 3), "BY": (3,),
    "LT": (2, 3), "LV": (2, 3), "EE": (2, 3), "FI": (2, 3), "SE": (1, 2), "NO": (1, 2), "DK": (1, 2), "IS": (0,),
    "TR": (3,), "CY": (2, 3), "MT": (1, 2), "IL": (2, 3), "PS": (2, 3), "LB": (2, 3), "JO": (3,), "SY": (3,),
    "IQ": (3,), "IR": (3.5, 4.5), "SA": (3,), "AE": (4,), "QA": (3,), "KW": (3,), "BH": (3,), "OM": (4,), "YE": (3,),
    "EG": (2, 3), "MA": (0, 1), "DZ": (1,), "TN": (1,), "LY": (2,), "NG": (1,), "GH": (0,), "CI": (0,), "SN": (0,),
    "CM": (1,), "KE": (3,), "ET": (3,), "TZ": (3,), "UG": (3,), "ZA": (2,), "ZW": (2,), "AO": (1,), "CD": (1, 2),
    "RU": tuple(range(2, 13)), "KZ": (5, 6), "UZ": (5,), "PK": (5,), "IN": (5.5,), "LK": (5.5,), "NP": (5.75,),
    "BD": (6,), "MM": (6.5,), "TH": (7,), "VN": (7,), "KH": (7,), "LA": (7,), "ID": (7, 8, 9), "MY": (8,), "SG": (8,),
    "PH": (8,), "CN": (8,), "HK": (8,), "MO": (8,), "TW": (8,), "KR": (9,), "KP": (9,), "JP": (9,), "MN": (7, 8),
    "AU": (8, 8.75, 9.5, 10, 10.5, 11), "NZ": (12, 13), "US": (-10, -9, -8, -7, -6, -5, -4), "CA": (-8, -7, -6, -5, -4, -3.5, -3, -2.5),
    "MX": (-8, -7, -6, -5), "BR": (-5, -4, -3, -2), "AR": (-3,), "CL": (-4, -3), "CO": (-5,), "PE": (-5,), "VE": (-4,),
    "EC": (-5, -6), "BO": (-4,), "PY": (-4, -3), "UY": (-3,), "CU": (-5, -4), "DO": (-4,), "PA": (-5,), "CR": (-6,),
    "GT": (-6,), "HN": (-6,), "SV": (-6,), "NI": (-6,), "JM": (-5,), "PR": (-4,),
}
BIG_PROVIDERS = re.compile(r"(?i)(google|gmail|outlook|microsoft|office365|hotmail|yahoo|amazon|apple|icloud|"
                           r"protection\.outlook|messagelabs|mimecast|proofpoint|pphosted|barracuda|sendgrid|mailgun|"
                           r"sparkpost|zoho|ovh|aruba|register\.it|libero|ionos|gmx)")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DAY_NAMES = ("lunedì", "martedì", "mercoledì", "giovedì", "venerdì", "sabato", "domenica")


def _off(d: dt.datetime | None) -> float | None:
    if d is None or d.utcoffset() is None:
        return None
    return d.utcoffset().total_seconds() / 3600


def _fmt_off(h: float | None) -> str:
    if h is None:
        return "?"
    sign = "+" if h >= 0 else "-"
    h = abs(h)
    return f"{sign}{int(h):02d}{int(round((h - int(h)) * 60)):02d}"


def _expected(country: str, lon: float | None) -> tuple[float, ...] | None:
    if country and country.upper() in TZ:
        return TZ[country.upper()]
    if lon is None:
        return None
    base = round(lon / 15)
    return tuple(range(base - 2, base + 3))


def analyze(rep, now: dt.datetime | None = None) -> dict:
    now = now or dt.datetime.now(dt.timezone.utc)
    ev = []
    if rep.date_dt:
        ev.append({"when": rep.date_dt.astimezone(dt.timezone.utc).isoformat(), "what": "Date",
                   "offset": _fmt_off(_off(rep.date_dt)), "source": rep.date})
    for h in rep.hops:
        if h.date:
            ev.append({"when": h.date.astimezone(dt.timezone.utc).isoformat(),
                       "what": tr("Received {a} (falso)", a=h.index) if getattr(h, "forged", False) else f"Received {h.index}",
                       "offset": _fmt_off(_off(h.date)), "source": h.by_host or "?", "delay": h.delay})
    for d in rep.dkim:
        if d.signed_at:
            ev.append({"when": d.signed_at.replace(" ", "T") + "+00:00", "what": f"DKIM t= ({d.domain})",
                       "offset": "+0000", "source": d.selector})
    for x in (rep.arc.sets if rep.arc else []):
        t = str(x.get("t", ""))
        if t.isdigit():
            ev.append({"when": dt.datetime.fromtimestamp(int(t), dt.timezone.utc).isoformat(), "what": f"ARC i={x.get('i')}",
                       "offset": "+0000", "source": x.get("domain", "")})
    ev.sort(key=lambda e: e["when"])
    out = {"events": ev, "findings": [], "span_s": None}
    dates = [h.date for h in rep.hops if h.date and not getattr(h, "forged", False)]
    if dates:
        out["span_s"] = (max(dates) - min(dates)).total_seconds()
    out["findings"] = _findings(rep, now)
    return out


def _findings(rep, now: dt.datetime) -> list[dict]:
    f, cat = [], "Percorso"
    d = rep.date_dt
    # anni impossibili / Date nel futuro rispetto a oggi (quando non ci sono Received a fare da confronto)
    if d is not None:
        if d.year < 1995:
            f.append(finding(2, cat, tr("Data dell'email impossibile ({a})", a=d.year), rep.date))
        elif (d - now).total_seconds() > 86400 and not any(h.date for h in rep.hops):
            f.append(finding(2, cat, tr("Data dell'email nel futuro"), tr('{a} (oggi è {b})', a=rep.date, b=now.strftime("%Y-%m-%d"))))
        m = re.match(r"\s*([A-Za-z]{3}),", rep.date or "")
        if m and m.group(1).lower() in WEEKDAYS and WEEKDAYS[d.weekday()] != m.group(1).lower():
            f.append(finding(1, cat, tr("Giorno della settimana sbagliato nell'header Date"),
                             tr("{a}: quel giorno era {b}", a=rep.date, b=tr(DAY_NAMES[d.weekday()]))))
    # passaggi nel futuro rispetto a oggi
    fut = [h for h in rep.hops if h.date and not getattr(h, "forged", False) and (h.date - now).total_seconds() > 86400]
    if fut:
        f.append(finding(1, cat, tr("Passaggio datato nel futuro"),
                         tr("Received {a}: {b}", a=fut[0].index, b=fut[0].date_raw[:60]), f"hop{fut[0].index}"))
    # salti lunghi fra un passaggio e il successivo
    long_jumps = [h for h in rep.hops if h.delay is not None and h.delay > 86400]
    if long_jumps:
        h = max(long_jumps, key=lambda x: x.delay)
        f.append(finding(1, cat, tr("Salto di {a} fra due passaggi", a=R.fmt_delay(h.delay)),
                         tr("Received {a} ({b}): messaggio rimasto fermo o header inventati", a=h.index, b=h.by_host or "?"),
                         f"hop{h.index}"))
    # lo stesso server (o la stessa organizzazione) scrive fusi diversi
    by_org: dict[str, set] = {}
    for h in rep.hops:
        o = _off(h.date)
        if o is None or getattr(h, "forged", False) or not h.by_host or R.valid_ip(h.by_host.strip("[]")):
            continue
        key = org_domain(h.by_host.lower().strip("[]."))
        if key and "." in key:
            by_org.setdefault(key, set()).add(o)
    for org, offs in by_org.items():
        offs = {o for o in offs if o != 0}
        if len(offs) >= 2 and max(offs) - min(offs) > 1:
            f.append(finding(1, cat, tr("Lo stesso server scrive fusi orari diversi ({a})", a=org),
                             ", ".join(_fmt_off(o) for o in sorted(offs)) + " · " + tr("Received probabilmente aggiunti a mano")))
            break
    # fuso dell'header Date contro il paese da cui è partita (client o primo server pubblico)
    if d is not None and _off(d) not in (None, 0):
        origin = next((n for n in rep.nodes if n.public and n.role in ("origin", "sender") and n.country), None)
        if origin is not None and not BIG_PROVIDERS.search(f"{origin.org} {origin.rdns} {origin.name}"):
            exp = _expected(origin.country, origin.lon)
            o = _off(d)
            if exp and min(abs(o - e) for e in exp) >= 3:
                f.append(finding(1, cat, tr("Fuso orario dell'header Date lontano dal paese di partenza"),
                                 tr("Date {a} ma l'email parte da {b} ({c}): orologio del mittente in un altro paese",
                                    a=_fmt_off(o), b=origin.place or origin.country, c=origin.ip), "node"))
    return f
