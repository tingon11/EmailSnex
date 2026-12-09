# EmailSnex — struttura del messaggio: header falsi, MIME malformato, crittografia obsoleta, domini inesistenti.
# Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Controlli sulla forma del messaggio, quelli che un analista fa a occhio leggendo il sorgente:

- Received e header "di trasporto" (Delivered-To, X-Google-*, X-Original-Sender…) scritti in mezzo agli header
  del mittente: i server li aggiungono sempre IN CIMA, quindi lì sono inventati da chi ha scritto l'email;
- header singoli ripetuti con valori diversi, Content-Transfer-Encoding inesistente, multipart/digest usato
  per parti HTML, boundary di chiusura malformato o assente;
- crittografia obsoleta: DKIM rsa-sha1 (vietato da RFC 8301), DomainKeys, TLS 1.0 / 1.1;
- domini con un'estensione (TLD) che non esiste, firma DKIM su un sottodominio "usa e getta" che contiene il
  nome del destinatario, frasi che si auto-dichiarano affidabili ("Trusted Sender").
"""
from __future__ import annotations

import re

from ..i18n import tr
from . import finding

# header che scrivono solo i server di arrivo / Google: se stanno fra gli header del mittente sono falsi
TRACE_ONLY = ("received", "delivered-to", "x-received", "x-google-smtp-source", "x-gm-message-state",
              "x-google-sender-delegation", "x-google-original-message-id", "x-google-original-from",
              "x-original-sender", "x-original-authentication-results", "x-forwarded-encrypted", "received-spf",
              "x-google-dkim-signature", "arc-seal", "arc-message-signature", "arc-authentication-results")
ORIGINATOR = ("from", "to", "subject", "message-id", "date", "cc", "reply-to")
SINGLE = ("from", "to", "subject", "date", "message-id", "sender", "reply-to", "cc", "content-type",
          "content-transfer-encoding", "mime-version", "content-length", "return-path")
CTE_OK = {"7bit", "8bit", "binary", "quoted-printable", "base64"}
TRUST_CLAIM = re.compile(r"(?i)\b(trusted|verified|safe|secure)[\s-]+(sender|message|email)\b|"
                         r"\bmittente\s+(attendibile|fidato|verificato)\b|\bthis (message|email) (is|was sent from) (a )?(trusted|safe|verified)")
TZ_NAMES = {"UT": 0, "UTC": 0, "GMT": 0, "Z": 0, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6,
            "PST": -8, "PDT": -7, "CET": 1, "CEST": 2, "MET": 1, "MEST": 2, "EET": 2, "EEST": 3, "WET": 0, "WEST": 1,
            "BST": 1, "IST": 5.5, "JST": 9, "KST": 9, "AEST": 10, "AEDT": 11, "MSK": 3}


def _items(msg) -> list[tuple[str, str]]:
    try:
        return [(k, str(v)) for k, v in msg.items()]
    except Exception:  # noqa: BLE001
        return [(k, "") for k in msg.keys()]


# estensioni riservate o d'uso interno (RFC 2606 / 6761 e reti aziendali): non "inventate"
INTERNAL_TLDS = {"local", "localdomain", "localhost", "lan", "home", "corp", "internal", "intranet", "intra", "private",
                 "priv", "test", "example", "invalid", "domain", "ad", "office", "mail", "exchange", "loc"}


def tld_status(domain: str) -> bool | None:
    """True = estensione esistente, False = inesistente, None = non verificabile (PSL non caricata, IP, vuoto)."""
    from .. import domains as D
    d = (domain or "").lower().strip(".")
    if not d or "." not in d or re.fullmatch(r"[\d.]+|\[.*\]", d) or ":" in d:
        return None
    tld = d.rsplit(".", 1)[1]
    if tld in INTERNAL_TLDS:
        return None
    if tld.startswith("xn--"):
        return None if D._psl is None else (tld in D._psl[0] or tld in D._psl[1])
    if D._psl is not None:
        rules, wild, _exc = D._psl
        return tld in rules or tld in wild
    return None


def analyze(rep, msg) -> dict:
    out: dict = {"findings": []}
    f = out["findings"]
    items = _items(msg) if msg is not None else []
    names = [k.lower() for k, _v in items]
    first_orig = next((i for i, n in enumerate(names) if n in ORIGINATOR), None)

    # --- header di trasporto scritti in mezzo agli header del mittente
    forged_rcv, forged_other = [], []
    # le mailing list (Google Groups, Mailman…) aggiungono in fondo X-Original-*, X-Google-* e simili: lì è normale
    is_list = any(n in ("list-id", "mailing-list", "x-mailing-list", "list-post") for n in names)
    if first_orig is not None:
        for i, (k, v) in enumerate(items):
            n = k.lower()
            if is_list and n != "received":
                continue
            if i > first_orig and (n in TRACE_ONLY or n.startswith(("x-google-", "x-gm-"))):
                (forged_rcv if n == "received" else forged_other).append((k, v))
    out["forged_received"] = [v[:300] for _k, v in forged_rcv]
    out["forged_headers"] = [f"{k}: {v[:160]}" for k, v in forged_other]
    if forged_rcv:
        bad = []
        for _k, v in forged_rcv:
            why = []
            if re.search(r"\bid\s+\S*[?&=]\S*", v):
                why.append(tr("l'id contiene parametri di un URL"))
            if re.search(r"(?i)\bfor\s+<x?>", v):
                why.append(tr("destinatario fittizio"))
            m = re.search(r"\bfrom\s+(\S+)", v)
            bad.append((m.group(1) if m else v[:40]) + (f" ({', '.join(why)})" if why else ""))
        f.append(finding(3, "Percorso", tr("Received falso scritto dal mittente"),
                         tr("{a}: compare fra gli header del messaggio, mentre i server aggiungono i Received sempre in "
                            "cima. Il passaggio è inventato per sembrare consegnato da un server attendibile", a="; ".join(bad)),
                         "route"))
    if forged_other:
        kinds = sorted({k for k, _v in forged_other}, key=str.lower)
        extra = ""
        xo = msg.get("X-Originating-IP") if msg is not None else None
        if xo:
            extra = " · " + tr("anche X-Originating-IP ({a}) sta nel blocco scritto dal mittente: non è verificabile",
                               a=str(xo).strip("[] "))
        f.append(finding(3, "Identità", tr("Header di Google o del server di arrivo falsificati dal mittente"),
                         tr("{a} fra gli header del mittente: li scrive solo il server che riceve l'email", a=", ".join(kinds)) + extra,
                         "headers"))

    # --- verdetto antispam del server di arrivo (solo negli header in cima, quelli scritti dal server)
    verdict = []
    phish = False
    for k, v in (items[:first_orig] if first_orig is not None else []):
        n, val = k.lower(), " ".join(v.split())
        lv = val.lower()
        if n == "x-spam-flag" and lv.startswith("yes") or n == "x-spam-status" and lv.startswith("yes") or \
                n == "x-suspected-spam" and lv.startswith("true") or n == "x-apple-action" and "junk" in lv or \
                n == "x-apple-movetofolder" and lv.startswith("junk"):
            verdict.append(f"{k}: {val[:60]}")
        elif n == "x-ms-exchange-organization-scl" and re.fullmatch(r"[5-9]", lv.strip()):
            verdict.append(f"{k}: {val}")
        elif n == "x-forefront-antispam-report":
            m = re.search(r"(?i)\bCAT:(H?PHSH|H?SPM|MALW|SPOOF|GIMP)\b", val)
            if m or re.search(r"(?i)\bSFV:SPM\b", val):
                verdict.append(f"{k}: " + (f"CAT:{m.group(1).upper()}" if m else "SFV:SPM"))
                phish = phish or bool(m and m.group(1).upper() in ("PHSH", "HPHSH", "MALW", "SPOOF"))
    out["receiver_verdict"] = verdict
    if verdict:
        f.append(finding(3 if phish else 2, "Autenticazione",
                         tr("Il server di arrivo l'aveva già classificata come phishing") if phish else
                         tr("Il server di arrivo l'aveva già messa nello spam"),
                         "; ".join(verdict[:4]) + " · " + tr("verdetto scritto in cima dal server che l'ha ricevuta"), "headers"))

    # --- header che si auto-dichiarano affidabili
    claims = [f"{k}: {v[:80]}" for k, v in items if TRUST_CLAIM.search(v or "")]
    hidden = " ".join(((rep.deep or {}).get("html") or {}).get("hidden", {}).get("samples", []))
    if TRUST_CLAIM.search(hidden):
        claims.append(tr("testo nascosto: «{a}»", a=TRUST_CLAIM.search(hidden).group(0)))
    out["trust_claims"] = claims
    if claims:
        f.append(finding(2, "Identità", tr("L'email si dichiara da sola «mittente fidato»"),
                         "; ".join(claims[:3]) + " · " + tr("nessun server serio scrive frasi del genere: servono a rassicurare "
                                                             "te e a ingannare i filtri"), "headers"))

    # --- header singoli ripetuti
    dup = {}
    for k, v in items:
        n = k.lower()
        if n in SINGLE:
            dup.setdefault(n, []).append(v.strip())
    dups = {n: vs for n, vs in dup.items() if len(vs) > 1 and len(set(vs)) > 1}
    out["duplicates"] = {n: vs[:4] for n, vs in dups.items()}
    if dups:
        f.append(finding(1, "Contenuto", tr("Header che dovrebbero essere unici ripetuti con valori diversi"),
                         "; ".join(f"{n}: {' / '.join(v[:40] for v in vs[:3])}" for n, vs in dups.items()), "headers"))
    # Delivered-To in più che non corrisponde a nessun destinatario (le liste di distribuzione invece sì)
    dl = [v.strip().lower() for k, v in items if k.lower() == "delivered-to"]
    rcpts = {a.lower() for a in re.findall(r"[\w.+-]+@[\w.-]+", " ".join([rep.to or "", rep.cc or ""]))}
    extra_dl = [v for v in dl[1:] if v != dl[0] and v not in rcpts]
    out["extra_delivered_to"] = extra_dl
    if extra_dl:
        f.append(finding(1, "Identità", tr("Delivered-To che non corrisponde ai destinatari"),
                         tr("{a}: oltre a quello vero ({b}) c'è un Delivered-To scritto dal mittente", a=", ".join(extra_dl),
                            b=dl[0]), "headers"))

    # --- struttura MIME
    mime = {"bad_cte": [], "digest_html": False, "boundary": ""}
    if msg is not None:
        for part in msg.walk():
            cte = str(part.get("Content-Transfer-Encoding", "") or "").strip().lower()
            if cte and cte not in CTE_OK:
                mime["bad_cte"].append(cte[:40])
            if part.get_content_type() == "multipart/digest":
                kids = part.get_payload() if part.is_multipart() else []
                if any(getattr(k, "get_content_maintype", lambda: "")() == "text" and k.get("Content-Type") for k in kids):
                    mime["digest_html"] = True
    raw = getattr(getattr(rep, "source", None), "raw", b"") or b""
    bnd = msg.get_boundary() if msg is not None and msg.is_multipart() else None
    if bnd and raw and not getattr(rep.source, "headers_only", False):
        b = bnd.encode("latin-1", "replace")
        closes = re.findall(rb"(?m)^--" + re.escape(b) + rb"--([^\r\n]*)", raw)
        if not closes:
            mime["boundary"] = tr("manca il boundary di chiusura")
        elif any(x.strip() for x in closes):
            mime["boundary"] = tr("boundary di chiusura seguito da caratteri estranei («{a}»)",
                                  a=closes[-1].strip().decode("latin-1")[:20])
    out["mime"] = mime
    problems = []
    if mime["bad_cte"]:
        problems.append(tr("Content-Transfer-Encoding inesistente: {a}", a=", ".join(dict.fromkeys(mime["bad_cte"]))))
    if mime["digest_html"]:
        problems.append(tr("multipart/digest usato per parti di testo o HTML (è fatto per raccolte di email)"))
    if mime["boundary"]:
        problems.append(mime["boundary"])
    if problems:
        f.append(finding(2 if mime["bad_cte"] or len(problems) > 1 else 1, "Contenuto",
                         tr("Struttura MIME malformata o insolita"),
                         "; ".join(problems) + " · " + tr("i filtri antispam leggono il messaggio in modo diverso dal "
                                                          "programma di posta"), "content"))

    # --- crittografia obsoleta
    from ..auth import parse_tags
    sigs = []
    for v in (msg.get_all("DKIM-Signature") or []) if msg is not None else []:
        try:
            sigs.append(parse_tags(" ".join(str(v).split())))
        except Exception:  # noqa: BLE001
            pass
    crypto = []
    for t in sigs:
        if (t.get("a", "") or "").lower().strip() == "rsa-sha1":
            crypto.append(tr("DKIM rsa-sha1 di {a} (vietato da RFC 8301)", a=t.get("d", "")))
    if "domainkey-signature" in names:
        crypto.append(tr("DomainKey-Signature (DomainKeys, sistema abbandonato nel 2007)"))
    old_tls = sorted({m.group(0) for h in getattr(rep, "hops", []) for m in
                      re.finditer(r"(?i)\b(TLS1(?:\.[01])?|TLSv1(?:\.[01])?|SSLv[23])\b(?![._\d])", h.raw or "")})
    if old_tls:
        crypto.append(tr("{a} nei Received (protocollo cifrato obsoleto)", a=", ".join(old_tls)))
    out["obsolete_crypto"] = crypto
    if crypto:
        f.append(finding(1, "Autenticazione", tr("Crittografia obsoleta nell'invio"), "; ".join(crypto) +
                         " · " + tr("tipico di kit di spam vecchi o di server non aggiornati"), "auth"))

    # --- firma DKIM personalizzata col nome del destinatario
    rcpt_users = set()
    for addr in re.findall(r"[\w.+-]+@[\w.-]+", " ".join([rep.to or "", str(msg.get("Delivered-To", "") if msg is not None else "")])):
        rcpt_users.add(addr.split("@")[0].lower())
    for v in (msg.get_all("Delivered-To") or []) if msg is not None else []:
        rcpt_users.add(str(v).strip().split("@")[0].lower())
    per_rcpt = []
    for t in sigs:
        i_tag = t.get("i", "") or ""
        dom = (t.get("d", "") or "").lower()
        local = (i_tag.split("@")[0] if "@" in i_tag else "").lower()
        if local and local in rcpt_users and len(local) > 2:
            per_rcpt.append(f"i={i_tag}")
        elif dom.count(".") >= 4 and re.search(r"\d{5,}", dom):
            per_rcpt.append(f"d={dom}")
    out["per_recipient_dkim"] = per_rcpt
    if per_rcpt:
        f.append(finding(2, "Autenticazione", tr("Firma DKIM creata apposta per questo invio"),
                         tr("{a}: sottodominio usa e getta (con numeri o con il tuo nome) usato per far passare la firma: "
                            "valida, ma non dice nulla di affidabile sul mittente", a="; ".join(per_rcpt[:2])), "auth"))

    # --- domini con estensione inesistente
    from ..analyzer import parse_addr
    from ..domains import domain_of
    where: dict[str, list[str]] = {}

    def add(label, dom):
        dom = (dom or "").lower().strip(".")
        if dom and tld_status(dom) is False:
            where.setdefault(dom, []).append(label)
    add("From", rep.from_domain)
    for h in ("Sender", "Reply-To", "Return-Path"):
        v = msg.get(h) if msg is not None else None
        if v:
            add(h, domain_of(parse_addr(str(v))[1]))
    # il Message-ID spesso porta il nome interno del server: conta solo se ha la stessa estensione inventata del From
    mid = str(msg.get("Message-ID", "") or "") if msg is not None else ""
    m = re.search(r"@([\w.-]+)>?", mid)
    if m and rep.from_domain and tld_status(rep.from_domain) is False and \
            m.group(1).lower().rsplit(".", 1)[-1] == rep.from_domain.lower().rsplit(".", 1)[-1]:
        add("Message-ID", m.group(1))
    lu = str(msg.get("List-Unsubscribe", "") or "") if msg is not None else ""
    for u in re.findall(r"https?://([^/>\s:]+)", lu):
        add("List-Unsubscribe", u)
    for ln in getattr(rep.content, "links", []) or []:
        add("link", ln.host)
    out["bad_tld"] = {d: sorted(set(w)) for d, w in where.items()}
    if where:
        top = 3 if any(w in ("From", "Reply-To", "link") for ws in where.values() for w in ws) else 2
        f.append(finding(top, "Identità", tr("Domini con un'estensione che non esiste"),
                         "; ".join(f"{d} ({', '.join(sorted(set(w)))})" for d, w in where.items()) + " · " +
                         tr("nessun registro gestisce .{a}: indirizzi inventati, nessuna risposta può arrivare a chi li ha scritti",
                            a=", .".join(sorted({d.rsplit('.', 1)[1] for d in where}))), "from"))

    # --- fuso orario contraddittorio nei Received ("+0000 (PDT)")
    tz_bad = []
    for h in getattr(rep, "hops", []):
        mm = re.search(r"([+-])(\d{2})(\d{2})\s*\(([A-Z]{1,5})\)", h.raw or "")
        if mm and mm.group(4) in TZ_NAMES:
            off = (1 if mm.group(1) == "+" else -1) * (int(mm.group(2)) + int(mm.group(3)) / 60)
            if abs(off - TZ_NAMES[mm.group(4)]) > 0.01:
                tz_bad.append(f"Received {h.index}: {mm.group(0)}")
    out["tz_mismatch"] = tz_bad
    if tz_bad:
        f.append(finding(1, "Percorso", tr("Fuso orario contraddittorio in un Received"),
                         "; ".join(tz_bad) + " · " + tr("l'ora e la sigla del fuso non coincidono: data scritta a mano"), "route"))
    return out
