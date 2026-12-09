# EmailSnex — impronta del programma di posta.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Ogni programma di posta lascia un'impronta: il formato del Message-ID, gli header che aggiunge e il
loro ordine. Qui si confronta il programma dichiarato (X-Mailer / User-Agent) con quello che la
struttura del messaggio fa pensare, e il dominio del mittente con il formato del Message-ID dei grandi
webmail (un'email "da Gmail" con un Message-ID che Gmail non genera è stata scritta altrove).

Indicativo: i programmi cambiano formato fra una versione e l'altra, e i server di passaggio possono
riscrivere alcuni header. Per questo i punti sono bassi e si danno solo se il mittente non è autenticato.
"""
from __future__ import annotations

import datetime as dt
import re

from ..domains import org_domain
from ..i18n import tr
from . import finding

# (nome, regex del Message-ID)
MID = (
    ("Gmail", re.compile(r"^<CA[A-Za-z0-9+_=\-]{20,}@mail\.gmail\.com>$")),
    ("Gmail (web)", re.compile(r"^<[0-9a-f.\-]+@mail\.gmail\.com>$", re.I)),
    ("Exchange / Microsoft 365", re.compile(r"^<[A-Za-z0-9]{20,}@[A-Za-z0-9]+\.(?:[a-z]{3,6}\d{2,3}\.)?prod\.outlook\.com>$", re.I)),
    ("Exchange", re.compile(r"^<[A-Za-z0-9]{20,}@[A-Za-z0-9.\-]*(?:exch|mbx|ex\d|mail)[A-Za-z0-9.\-]*>$", re.I)),
    ("Outlook (POP/IMAP)", re.compile(r"^<[0-9a-f]{12}\$[0-9a-f]{8}\$[0-9a-f]{8}@[^>]+>$", re.I)),
    ("Postmark", re.compile(r"^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@mtasv\.net>$", re.I)),
    ("Thunderbird", re.compile(r"^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[^>]+>$")),
    ("Apple Mail", re.compile(r"^<[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}@[^>]+>$")),
    ("Yahoo", re.compile(r"^<\d+\.\d+\.\d+@mail\.yahoo\.com>$")),
    ("Amazon SES", re.compile(r"^<0[0-9a-f]{15}-[0-9a-f\-]{36}-0{6}@[\w.\-]*amazonses\.com>$", re.I)),
    ("Zimbra / JavaMail", re.compile(r"^<\d+\.\d+\.\d+(?:\.JavaMail\.[^@]+)?@[^>]+>$")),
    ("PHPMailer / Roundcube", re.compile(r"^<[0-9a-f]{32}@[^>]+>$", re.I)),
    ("PHPMailer 6", re.compile(r"^<[A-Za-z0-9]{40,}@[^>]+>$")),
    ("Python (email.utils)", re.compile(r"^<\d{16,}\.\d+\.\d+@[^>]+>$")),
    ("SendGrid", re.compile(r"^<[A-Za-z0-9_\-]{20,}@[\w.\-]*(?:sendgrid|geopod)[\w.\-]*>$", re.I)),
)
# (programma, regex sul valore di X-Mailer / User-Agent)
CLIENTS = (
    ("Outlook", re.compile(r"(?i)microsoft (office )?outlook|outlook \d|microsoft-macoutlook")),
    ("Thunderbird", re.compile(r"(?i)thunderbird|icedove|seamonkey")),
    ("Apple Mail", re.compile(r"(?i)apple mail|iphone mail|ipad mail|mac os x mail")),
    ("Gmail", re.compile(r"(?i)\bgmail\b")),
    ("Roundcube", re.compile(r"(?i)roundcube")),
    ("PHPMailer", re.compile(r"(?i)phpmailer")),
    ("Zimbra", re.compile(r"(?i)zimbra")),
    ("eM Client", re.compile(r"(?i)em client")),
    ("Evolution", re.compile(r"(?i)evolution")),
    ("SquirrelMail", re.compile(r"(?i)squirrelmail")),
    ("Horde", re.compile(r"(?i)horde|imp/")),
    ("Lotus Notes", re.compile(r"(?i)lotus notes|domino")),
    ("Yahoo", re.compile(r"(?i)yahoomail|ymail")),
    ("Python", re.compile(r"(?i)python|smtplib")),
    ("swaks", re.compile(r"(?i)swaks")),
)
# header tipici del programma (almeno uno deve esserci se il programma è davvero quello)
EXPECT = {
    "Outlook": ("thread-index", "x-ms-has-attach", "x-ms-tnef-correlator", "content-language", "x-ms-exchange-organization-authas",
                "x-mimeole", "x-ms-office365-filtering-correlation-id"),
    "Thunderbird": ("user-agent", "content-language"),
    "Apple Mail": ("x-mailer", "mime-version"),
    "Gmail": ("x-gm-message-state", "x-google-smtp-source", "x-received"),
}
FREEMAIL_MID = {  # dominio del From -> regex che il Message-ID deve rispettare se scritto dalla webmail
    "gmail.com": re.compile(r"@mail\.gmail\.com>$", re.I), "googlemail.com": re.compile(r"@mail\.gmail\.com>$", re.I),
    "outlook.com": re.compile(r"(prod\.outlook\.com|outlook\.com|hotmail\.com|phx\.gbl)>$", re.I),
    "hotmail.com": re.compile(r"(prod\.outlook\.com|outlook\.com|hotmail\.com|phx\.gbl)>$", re.I),
    "hotmail.it": re.compile(r"(prod\.outlook\.com|outlook\.com|hotmail\.com|phx\.gbl)>$", re.I),
    "live.com": re.compile(r"(prod\.outlook\.com|outlook\.com|hotmail\.com|phx\.gbl)>$", re.I),
    "outlook.it": re.compile(r"(prod\.outlook\.com|outlook\.com|hotmail\.com|phx\.gbl)>$", re.I),
    "yahoo.com": re.compile(r"(yahoo\.com|yahoo\.it)>$", re.I), "yahoo.it": re.compile(r"(yahoo\.com|yahoo\.it)>$", re.I),
    "icloud.com": re.compile(r"(icloud\.com|me\.com|apple\.com|@[^>]+)>$", re.I),
}
TRACE = {"received", "return-path", "delivered-to", "x-received", "authentication-results", "arc-seal", "arc-message-signature",
         "arc-authentication-results", "dkim-signature", "received-spf", "x-original-to", "x-gm-message-state",
         "x-google-smtp-source", "x-google-dkim-signature", "x-ms-exchange-organization-authsource"}


def analyze(rep) -> dict:
    names = [k for k, _v in rep.headers]
    low = [n.lower() for n in names]
    comp = [n for n in names if n.lower() not in TRACE and not n.lower().startswith(("x-ms-exchange", "x-forefront",
                                                                                    "x-microsoft-antispam", "x-eopattributed"))]
    mid = (rep.message_id or "").strip()
    mid_kind = next((name for name, rx in MID if rx.match(mid)), "")
    xm = next((v for k, v in rep.headers if k.lower() == "x-mailer"), "")
    ua = next((v for k, v in rep.headers if k.lower() == "user-agent"), "")
    claimed = next((name for name, rx in CLIENTS if rx.search(xm or "")), "") or \
        next((name for name, rx in CLIENTS if rx.search(ua or "")), "")
    present = set(low)
    out = {"x_mailer": xm, "user_agent": ua, "claimed": claimed, "message_id_kind": mid_kind,
           "header_order": comp[:30], "mime_version_raw": next((v for k, v in rep.headers if k.lower() == "mime-version"), ""),
           "notes": [], "findings": []}
    # Message-ID con data dentro (Python email.utils): confronta con Date
    m = re.match(r"^<(\d{16,})\.\d+\.\d+@", mid)
    if m and rep.date_dt:
        try:
            t = dt.datetime.fromtimestamp(int(m.group(1)) / 100, dt.timezone.utc)
            out["message_id_time"] = t.isoformat()
            out["message_id_vs_date_s"] = round(abs((t - rep.date_dt).total_seconds()))
        except (ValueError, OverflowError, OSError):
            pass
    # coerenza programma dichiarato / struttura (le piattaforme di invio riscrivono il Message-ID: non è una contraddizione)
    if mid_kind in ("Postmark", "Amazon SES", "SendGrid"):
        mid_kind_cmp = ""
    else:
        mid_kind_cmp = mid_kind
    if claimed in EXPECT and not any(h in present for h in EXPECT[claimed]):
        out["notes"].append(tr("{a} dichiarato ma mancano gli header che aggiunge sempre ({b})", a=claimed,
                               b=", ".join(EXPECT[claimed][:3])))
    if claimed == "Outlook" and mid_kind_cmp and mid_kind_cmp not in ("Exchange / Microsoft 365", "Exchange", "Outlook (POP/IMAP)"):
        out["notes"].append(tr("X-Mailer dice Outlook ma il Message-ID è nel formato di {a}", a=mid_kind))
    if claimed == "Thunderbird" and mid_kind_cmp and mid_kind_cmp != "Thunderbird":
        out["notes"].append(tr("User-Agent dice Thunderbird ma il Message-ID è nel formato di {a}", a=mid_kind))
    if claimed == "Apple Mail" and mid_kind_cmp and mid_kind_cmp != "Apple Mail":
        out["notes"].append(tr("X-Mailer dice Apple Mail ma il Message-ID è nel formato di {a}", a=mid_kind))
    if claimed == "Thunderbird" and comp and comp[0].lower() not in ("message-id", "content-type", "date", "mime-version"):
        out["notes"].append(tr("ordine degli header diverso da quello di Thunderbird (inizia con {a})", a=comp[0]))
    if claimed and claimed not in ("PHPMailer", "Python", "swaks") and mid_kind in ("PHPMailer / Roundcube", "PHPMailer 6",
                                                                                    "Python (email.utils)") and claimed != "Roundcube":
        out["notes"].append(tr("il Message-ID è quello di una libreria di invio automatico ({a})", a=mid_kind))
        out["library_mid"] = True
    if xm and ua and _product(xm) and _product(ua) and _product(xm) != _product(ua):
        out["notes"].append(tr("X-Mailer e User-Agent indicano due programmi diversi"))
    if out.get("message_id_vs_date_s", 0) > 86400:
        out["notes"].append(tr("la data dentro il Message-ID non corrisponde all'header Date"))
    fd = org_domain(rep.from_domain or "")
    rx = FREEMAIL_MID.get(fd)
    out["freemail_mid_ok"] = None if rx is None or not mid else bool(rx.search(mid))
    out["findings"] = _findings(rep, out)
    return out


def _product(s: str) -> str:
    return next((name for name, rx in CLIENTS if rx.search(s)), "")


def _findings(rep, out: dict) -> list[dict]:
    f = []
    authenticated = bool(rep.online and rep.dmarc and rep.dmarc.result == "pass")
    if out["freemail_mid_ok"] is False and not authenticated:
        f.append(finding(2, "Identità", tr("Message-ID non compatibile con {a}", a=rep.from_domain),
                         tr("{a}: le email scritte davvero su {b} hanno un altro formato", a=rep.message_id, b=rep.from_domain), "from"))
    if out["notes"]:
        pts = 0 if authenticated else (2 if out.get("library_mid") else 1)
        f.append(finding(pts, "Identità", tr("Programma di posta dichiarato non coerente con il messaggio"),
                         "; ".join(out["notes"])[:300], "mailer"))
    return f
