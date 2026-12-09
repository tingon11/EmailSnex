# EmailSnex — domini e mittenti che ne imitano altri.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Omoglifi (lettere di altri alfabeti identiche a quelle latine), punycode, typosquatting e nome
visualizzato che imita mittenti fidati.

Si confrontano i domini del messaggio (From, Reply-To, Return-Path, host dei link) con:
- i marchi più imitati (domains.BRANDS);
- i "domini da proteggere": quelli scritti in Config e il dominio dei destinatari. Un dominio quasi
  uguale a quello della tua azienda è il segnale più forte di una truffa BEC (finto fornitore, finto
  collega, finto amministratore).

Il controllo di base (domains.lookalike, solo sui marchi) resta com'è: qui si aggiungono solo i casi
che non copre, senza contare due volte lo stesso dominio.
"""
from __future__ import annotations

import re
import unicodedata

from ..domains import BRAND_OWNED, BRANDS, decode_idna, domain_of, levenshtein, lookalike as basic_lookalike, org_domain, skeleton
from ..i18n import tr
from . import finding

# lettere di altri alfabeti -> lettera latina che imitano (oltre a quelle già in domains.skeleton)
HOMO = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "ӏ": "l", "ո": "n", "һ": "h", "ԛ": "q", "ԝ": "w", "ⅼ": "l", "ᴠ": "v", "ν": "v", "ο": "o", "α": "a",
    "ε": "e", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ɑ": "a", "ʏ": "y", "ʀ": "r",
    "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŀ": "l", "ƚ": "l", "ɩ": "i", "ɪ": "i", "ʟ": "l", "ｍ": "m",
    "в": "b", "к": "k", "м": "m", "н": "h", "т": "t", "ь": "b", "ӡ": "3", "ɢ": "g", "ɴ": "n", "ᴏ": "o", "ᴄ": "c",
    "ᴅ": "d", "ᴇ": "e", "ᴊ": "j", "ᴋ": "k", "ᴍ": "m", "ᴘ": "p", "ᴛ": "t", "ᴜ": "u", "ᴡ": "w", "ᴢ": "z",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x",
    "Ѕ": "s", "І": "i", "Ј": "j", "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m",
    "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
})
INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿­͏᠎]")
KEYBOARD = {  # tasti vicini (QWERTY / QWERTZ / AZERTY insieme: basta che siano vicini in uno dei tre)
    "q": "wa12z", "w": "qesa23z", "e": "wrds34", "r": "etfd45", "t": "rygf56z", "y": "tuhg67z", "u": "yijh78",
    "i": "uokj89", "o": "iplk90", "p": "ol0", "a": "qwszy", "s": "awedxz", "d": "serfcx", "f": "drtgvc",
    "g": "ftyhbv", "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asxyt", "x": "zsdc",
    "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
ROLE_WORDS = re.compile(r"(?i)\b(ceo|cfo|coo|cto|direttore|direttrice|director|presidente|president|"
                        r"amministratore delegato|managing director|geschäftsführer|directeur|director general|"
                        r"helpdesk|help desk|it support|it department|ufficio it|servizio it|hr|risorse umane|"
                        r"human resources|payroll|ufficio paghe|buste paga|contabilit[àa]|accounting|accounts payable|"
                        r"finance|finanza|amministrazione|tesoreria|treasury|ufficio acquisti|procurement|legal|"
                        r"ufficio legale|webmaster|postmaster|mail ?admin|it-?abteilung|service informatique)\b")
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.it", "live.com", "live.it", "yahoo.com",
             "yahoo.it", "icloud.com", "me.com", "libero.it", "virgilio.it", "aol.com", "gmx.com", "gmx.net", "gmx.de",
             "web.de", "mail.com", "proton.me", "protonmail.com", "yandex.com", "yandex.ru", "mail.ru", "zoho.com",
             "tiscali.it", "alice.it", "tim.it", "email.it", "inwind.it", "outlook.it", "msn.com", "qq.com", "163.com"}


def ascii_skeleton(s: str) -> str:
    s = (s or "").translate(HOMO)
    return skeleton(s)


def scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isascii() and not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        out.add(name.split(" ")[0])
    return out


def damerau(a: str, b: str) -> int:
    """Distanza di Damerau-Levenshtein (con lo scambio di due lettere vicine)."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 3:
        return 99
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def typo_kind(name: str, target: str) -> str:
    """Che tipo di errore di battitura trasforma `target` in `name` (stringa vuota se nessuno)."""
    if name == target:
        return ""
    if name.replace("-", "") == target.replace("-", ""):
        return tr("trattino aggiunto o tolto")
    if len(name) == len(target):
        diff = [(x, y) for x, y in zip(name, target) if x != y]
        if len(diff) == 1:
            x, y = diff[0]
            if x.isascii() and y.isascii() and bin(ord(x) ^ ord(y)).count("1") == 1:
                return tr("bitsquatting (un bit diverso: {a}→{b})", a=y, b=x)
            if x in KEYBOARD.get(y, ""):
                return tr("tasto vicino ({a}→{b})", a=y, b=x)
            return tr("una lettera sostituita ({a}→{b})", a=y, b=x)
        if len(diff) == 2:
            i = next(k for k, (x, y) in enumerate(zip(name, target)) if x != y)
            if i + 1 < len(name) and name[i] == target[i + 1] and name[i + 1] == target[i]:
                return tr("due lettere scambiate")
    if len(name) == len(target) + 1:
        for i in range(len(name)):
            if name[:i] + name[i + 1:] == target:
                return tr("lettera raddoppiata") if i > 0 and name[i] == name[i - 1] else tr("lettera in più ({a})", a=name[i])
    if len(name) + 1 == len(target):
        for i in range(len(target)):
            if target[:i] + target[i + 1:] == name:
                return tr("lettera mancante ({a})", a=target[i])
    dist = damerau(name, target)
    if (dist == 1 and len(target) >= 5) or (dist == 2 and len(target) >= 10):
        return tr("{a} lettere di differenza", a=dist)
    return ""


def compare(domain: str, targets: list[str], brands: bool = False) -> tuple[str, str] | None:
    """(dominio imitato, come) se `domain` imita uno dei `targets` senza esserlo."""
    dom = (domain or "").lower().strip(".")
    if not dom or re.fullmatch(r"[\d.:\[\]]+", dom):
        return None
    uni = decode_idna(dom)
    org = org_domain(uni)
    if not org:
        return None
    labels = org.split(".")
    name, tld = labels[0], ".".join(labels[1:])
    for t in targets:
        if org == t or org_domain(dom) == t:
            return None
    if org in BRAND_OWNED or org_domain(dom) in BRAND_OWNED:
        return None
    for t in targets:
        tname, ttld = t.split(".")[0], ".".join(t.split(".")[1:])
        if len(tname) < 4:
            continue
        # omoglifi: lettere di un altro alfabeto
        if not org.isascii() and ascii_skeleton(name) == ascii_skeleton(tname):
            sc = scripts(name)
            return t, tr("omoglifi: «{a}» usa lettere {b} che sembrano «{c}»", a=uni, b="/".join(sorted(sc)) or "?", c=t)
        if ascii_skeleton(name) == ascii_skeleton(tname) and name != tname:
            return t, tr("caratteri simili ({a} ~ {b})", a=name, b=tname)
        if name == tname and tld != ttld:
            if brands and (len(tld) == 2 or tld.split(".")[0] in ("co", "com", "ne", "or") and len(tld.split(".")[-1]) == 2):
                continue                          # sito nazionale del marchio (amazon.de, ebay.co.uk)
            return t, tr("stesso nome con un'altra estensione (.{a})", a=tld)
        k = typo_kind(name, tname)
        if k and len(tname) >= 5:
            return t, tr("typosquatting di {a}: {b}", a=t, b=k)
        if len(tname) >= 5 and tname in name.replace("-", "") and name != tname and \
                ("-" in name or name.startswith(tname) or name.endswith(tname)):
            return t, tr("contiene il nome {a} con parole aggiunte ({b})", a=tname, b=name)
    # marchio solo come sottodominio di un altro dominio (paypal.com.verifica-conto.xyz)
    sub = dom[: -len(org_domain(dom))].strip(".") if org_domain(dom) and dom != org_domain(dom) else ""
    if sub:
        for t in targets:
            tname = t.split(".")[0]
            if len(tname) >= 5 and (t in sub or re.search(rf"(^|[.\-]){re.escape(tname)}([.\-]|$)", sub)):
                return t, tr("il nome {a} è solo un sottodominio di {b}", a=t, b=org_domain(dom))
    return None


def analyze(rep, protect: list[str] | None = None) -> dict:
    protect = [p for p in (protect or []) if p]
    brands = [org_domain(b) for b in BRANDS]
    out: dict = {"protected": protect, "domains": [], "display_name": {}, "findings": []}
    fd = rep.from_domain
    cands = [("From", fd), ("Reply-To", domain_of(rep.reply_to)), ("Return-Path", domain_of(rep.return_path)),
             ("Sender", domain_of(rep.sender))]
    cands += [("link", h) for h in list(dict.fromkeys(ln.host for ln in rep.content.links if ln.host))[:60]]
    for where, d in cands:
        if not d:
            continue
        uni = decode_idna(d)
        row = {"where": where, "domain": d, "unicode": uni if uni != d else "", "scripts": sorted(scripts(org_domain(uni).split(".")[0])),
               "imitates": "", "how": "", "kind": ""}
        hit = compare(d, protect) if protect else None
        if hit:
            row.update(imitates=hit[0], how=hit[1], kind="protected")
        else:
            hit = compare(d, brands, brands=True)
            if hit:
                row.update(imitates=hit[0], how=hit[1], kind="brand")
        row["mixed_script"] = len(set(row["scripts"]) - {"DIGIT"}) > 1
        if row["imitates"] or row["unicode"] or row["mixed_script"]:
            out["domains"].append(row)
    out["display_name"] = _display(rep, protect, brands)
    out["findings"] = _findings(rep, out, protect)
    return out


def _display(rep, protect: list[str], brands: list[str]) -> dict:
    name = rep.from_name or ""
    info = {"name": name, "invisible": len(INVISIBLE.findall(name)), "homoglyph_brand": "", "protected_org": "",
            "role": "", "self_sent": False}
    if not name:
        return info
    clean = INVISIBLE.sub("", name)
    sk = ascii_skeleton(clean.lower())
    low = clean.lower()
    for b in brands:
        bn = b.split(".")[0]
        if len(bn) >= 4 and re.search(rf"\b{re.escape(bn)}\b", sk) and not re.search(rf"\b{re.escape(bn)}\b", low):
            info["homoglyph_brand"] = bn
            break
    if not info["homoglyph_brand"]:
        # I maiuscola e l minuscola sono identiche in molti caratteri: «lCIoud» si legge «iCloud»
        from ..domains import BRAND_NAMES
        names = [b.split(".")[0] for b in brands] + list(BRAND_NAMES)
        for variant in (clean.translate(str.maketrans("Il", "lI")), clean.replace("l", "I"), clean.replace("I", "l")):
            v = variant.lower()
            if v == low:
                continue
            hit = next((bn for bn in names if len(bn) >= 4 and re.search(rf"\b{re.escape(bn)}\b", v)
                        and not re.search(rf"\b{re.escape(bn)}\b", low)), "")
            if hit:
                info["swapped_brand"] = hit
                break
    for p in protect:
        pn = p.split(".")[0]
        if len(pn) >= 4 and (pn in sk.replace(" ", "") or p in low) and not (rep.from_domain and org_domain(rep.from_domain) == p):
            info["protected_org"] = p
            break
    m = ROLE_WORDS.search(clean)
    if m:
        info["role"] = m.group(1)
    to_addrs = {a.lower() for a in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", rep.to or "")}
    info["self_sent"] = bool(rep.from_addr and rep.from_addr.lower() in to_addrs)
    return info


def _findings(rep, out: dict, protect: list[str]) -> list[dict]:
    f = []
    authenticated = bool(rep.online and rep.dmarc and rep.dmarc.result == "pass")
    basic_from = basic_lookalike(rep.from_domain) if rep.from_domain else None
    for row in out["domains"]:
        where, d = row["where"], row["domain"]
        if row["imitates"]:
            if row["kind"] == "brand":
                if where == "From" and basic_from:
                    continue                              # già contato dall'indicatore di base
                if where == "link" and (rep.link_hosts.get(d) or {}).get("lookalike"):
                    continue
            pts = {"From": 4, "Reply-To": 3, "Return-Path": 2, "Sender": 2, "link": 3}.get(where, 2)
            if row["kind"] == "protected":
                pts = max(pts, 4 if where in ("From", "Reply-To") else 3)
                title = tr("{a}: dominio che imita {b} (la tua organizzazione o quella del destinatario)", a=where, b=row["imitates"])
            else:
                title = tr("{a}: dominio che imita {b}", a=where, b=row["imitates"])
            shown = f"{d} ({row['unicode']})" if row["unicode"] else d
            f.append(finding(pts, "Identità" if where != "link" else "Contenuto", title, f"{shown}: {row['how']}",
                             "from" if where == "From" else "link" if where == "link" else where.lower()))
        elif row["unicode"] and where != "link":
            f.append(finding(2, "Identità", tr("{a}: dominio con caratteri internazionali (punycode)", a=where),
                             tr("{a} si legge «{b}»", a=d, b=row["unicode"]), "from"))
        if row["mixed_script"] and not row["imitates"]:
            f.append(finding(2, "Identità" if where != "link" else "Contenuto",
                             tr("{a}: dominio che mescola alfabeti diversi", a=where),
                             f"{row['unicode'] or d}: {', '.join(row['scripts'])}", "link" if where == "link" else "from"))
    dn = out["display_name"]
    name = dn.get("name", "")
    if dn.get("invisible"):
        f.append(finding(2, "Identità", tr("Caratteri invisibili nel nome del mittente"),
                         tr("{a} caratteri nascosti in «{b}»: servono a ingannare i filtri", a=dn["invisible"], b=INVISIBLE.sub("", name)), "from"))
    if dn.get("homoglyph_brand"):
        f.append(finding(3, "Identità", tr("Il nome del mittente scrive {a} con lettere di altri alfabeti", a=dn["homoglyph_brand"]),
                         f"«{name}» <{rep.from_addr}>", "from"))
    if dn.get("swapped_brand"):
        from ..domains import brand_owns
        if not brand_owns(dn["swapped_brand"], rep.from_domain or ""):
            pretty = {"icloud": "iCloud", "paypal": "PayPal", "linkedin": "LinkedIn", "quickbooks": "QuickBooks",
                      "onedrive": "OneDrive", "sharepoint": "SharePoint", "docusign": "DocuSign"}.get(
                dn["swapped_brand"], dn["swapped_brand"].title())
            f.append(finding(3, "Identità", tr("Il nome del mittente imita {a} scambiando lettere uguali a vista (I maiuscola, l minuscola)",
                                               a=pretty), f"«{name}» <{rep.from_addr}>", "from"))
    if dn.get("protected_org") and not authenticated:
        f.append(finding(3, "Identità", tr("Il nome del mittente imita {a} ma l'indirizzo è di un altro dominio", a=dn["protected_org"]),
                         f"«{name}» <{rep.from_addr}>", "from"))
    fd = org_domain(rep.from_domain or "")
    if dn.get("role") and (fd in FREE_MAIL or (protect and fd not in protect and not authenticated)):
        basic = re.search(r"(?i)\b(support|assistenza|admin|amministrazione|security|sicurezza|ufficio)\b", name) and fd in FREE_MAIL
        if not basic:
            pts = 2 if fd in FREE_MAIL else 1
            f.append(finding(pts, "Identità", tr("Nome da ruolo aziendale ({a}) con un indirizzo esterno", a=dn["role"]),
                             tr("«{a}» <{b}>: tipico delle truffe del finto dirigente (CEO fraud)", a=name, b=rep.from_addr), "from"))
    if dn.get("self_sent") and not authenticated:
        f.append(finding(2, "Identità", tr("Il mittente è il destinatario stesso"),
                         tr("{a}: tipico delle email di estorsione che fingono di arrivare dalla tua casella", a=rep.from_addr), "from"))
    return f
