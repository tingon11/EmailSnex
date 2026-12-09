# EmailSnex — DKIM e ARC in profondità.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""La verifica crittografica vera (ricalcolo degli hash e controllo della firma RSA / Ed25519 con la
chiave pubblicata nel DNS) è in auth.py. Qui si legge il risultato più a fondo:

DKIM  firma valida ma corpo cambiato (o viceversa), l= (testo aggiunto dopo la parte firmata),
      header importanti non firmati o aggiunti dopo la firma (header injection), firma molto più
      vecchia della consegna (DKIM replay), confronto con il verdetto del server che l'ha ricevuta.
ARC   ogni passaggio: sigillo (AS), firma del messaggio (AMS), cv=, cosa aveva visto quel server
      (SPF / DKIM / DMARC); numerazione della catena; da quale passaggio il contenuto è integro.
"""
from __future__ import annotations

import datetime as dt
import re

from .. import auth as A
from ..domains import aligned
from ..i18n import tr
from . import finding

IMPORTANT = ("from", "subject", "to", "cc", "reply-to", "date", "message-id", "content-type", "sender")
REPLAY_DAYS = 7


def analyze(rep) -> dict:
    out = {"dkim": [], "arc": {}, "findings": []}
    try:
        headers, body = A.split_message(rep.source.raw)
    except Exception:  # noqa: BLE001
        headers, body = [], b""
    counts: dict[str, int] = {}
    for h in headers:
        counts[h.name.lower()] = counts.get(h.name.lower(), 0) + 1
    sigs = [h for h in headers if h.name.lower() == "dkim-signature"]
    first_hop = min((h.date for h in rep.hops if h.date and not getattr(h, "forged", False)), default=None)
    last_hop = max((h.date for h in rep.hops if h.date and not getattr(h, "forged", False)), default=None)
    seen = _receiver_dkim(rep)
    for k, d in enumerate(rep.dkim):
        sig = sigs[k] if k < len(sigs) else None
        tags = A.parse_tags(A.header_value(sig)) if sig is not None else {}
        info = {"domain": d.domain, "selector": d.selector, "result": d.result,
                "algorithm": d.algorithm or " ".join(str(tags.get("a", "")).split()),
                "key_bits": d.key_bits, "canon": d.canon or " ".join(str(tags.get("c", "")).split()), "body_ok": d.body_ok,
                "signature_ok": None, "aligned": bool(rep.from_domain and aligned(d.domain, rep.from_domain)),
                "signed_headers": d.headers or [x.strip() for x in " ".join(str(tags.get("h", "")).split()).split(":") if x.strip()], "unsigned_important": [], "injected": [], "oversigned": [],
                "length_tag": d.length, "unsigned_body_bytes": 0, "signed_at": d.signed_at, "age_at_delivery": None,
                "receiver_verdict": ""}
        if d.result == "pass":
            info["signature_ok"] = True
        elif d.result == "fail":
            info["signature_ok"] = "corpo modificato" in (d.reason or "")
        hlist = [x.strip().lower() for x in (d.headers or " ".join(str(tags.get("h", "")).split()).split(":")) if x.strip()]
        for name in IMPORTANT:
            n_msg, n_sig = counts.get(name, 0), hlist.count(name)
            if n_msg and not n_sig:
                info["unsigned_important"].append(name)
            if n_sig and n_msg > n_sig:
                info["injected"].append(f"{name} ×{n_msg - n_sig}")
            if n_sig > n_msg:
                info["oversigned"].append(name)
        if d.length is not None and body:
            bcanon = (d.canon.lower().split("/", 1) + ["simple"])[1] if "/" in d.canon else "simple"
            full = A.canon_body(body, bcanon)
            info["unsigned_body_bytes"] = max(0, len(full) - d.length)
        t = tags.get("t", "")
        if t.isdigit() and first_hop:
            signed = dt.datetime.fromtimestamp(int(t), dt.timezone.utc)
            info["age_at_delivery"] = round((first_hop - signed).total_seconds())
            if last_hop and (signed - last_hop).total_seconds() > 3600:
                info["signed_after_delivery"] = True
        rv = seen.get(d.domain.lower())
        if rv:
            info["receiver_verdict"] = rv
        out["dkim"].append(info)
    out["arc"] = _arc(rep, headers)
    out["findings"] = _findings(rep, out)
    return out


def _receiver_dkim(rep) -> dict[str, str]:
    """Verdetto DKIM scritto dal server di arrivo, per dominio (header.d / header.i)."""
    res: dict[str, str] = {}
    for e in rep.auth_results:
        if e.method != "dkim" or e.header.lower() != "authentication-results":
            continue
        d = (e.props.get("header.d") or e.props.get("header.i", "").split("@")[-1]).lower()
        if d and d not in res:
            res[d] = e.result
    return res


def _arc(rep, headers) -> dict:
    a = rep.arc
    if not a or not a.instances:
        return {"instances": 0}
    per_i: dict[int, dict[str, int]] = {}
    for h in headers:
        ln = h.name.lower()
        if ln in ("arc-seal", "arc-message-signature", "arc-authentication-results"):
            m = re.search(r"\bi\s*=\s*(\d+)", A.header_value(h))
            if m:
                per_i.setdefault(int(m.group(1)), {}).setdefault(ln, 0)
                per_i[int(m.group(1))][ln] += 1
    problems = []
    nums = sorted(per_i)
    if nums and nums != list(range(1, max(nums) + 1)):
        problems.append(tr("numerazione con buchi: {a}", a=", ".join(map(str, nums))))
    dup = [i for i, c in per_i.items() if any(v > 1 for v in c.values())]
    if dup:
        problems.append(tr("istanze duplicate: {a}", a=", ".join(map(str, dup))))
    if max(nums or [0]) > 50:
        problems.append(tr("più di 50 istanze"))
    hops = []
    for x in a.sets:
        seen = {}
        try:
            for e in A.parse_auth_results(re.sub(r"^\s*i=\d+;\s*", "", x.get("aar", "") or "")):
                if e.method in ("spf", "dkim", "dmarc") and e.method not in seen:
                    seen[e.method] = e.result
            authserv = (x.get("aar", "") or "").split(";")
            authserv = re.sub(r"^\s*i=\d+\s*", "", authserv[1] if len(authserv) > 1 else "").strip()
        except Exception:  # noqa: BLE001
            authserv = ""
        t = x.get("t", "")
        when = dt.datetime.fromtimestamp(int(t), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if str(t).isdigit() else ""
        hops.append({"i": x.get("i"), "sealer": x.get("domain", ""), "selector": x.get("selector", ""),
                     "seal": x.get("seal", ""), "cv": x.get("cv", ""), "ams": x.get("ams_result", x.get("ams", "")),
                     "ams_body_ok": x.get("ams_body_ok"), "authserv": authserv[:80], "saw": seen, "when": when})
        if x.get("i") == 1 and x.get("cv") not in ("none", ""):
            problems.append(tr("la prima istanza deve avere cv=none (ha cv={a})", a=x.get("cv")))
        if (x.get("i") or 0) > 1 and x.get("cv") == "none":
            problems.append(tr("istanza {a} con cv=none: la catena è stata ricominciata", a=x.get("i")))
    oldest = next((h["i"] for h in hops if h["ams"] == "pass"), None)
    fail_at = next((h["i"] for h in hops if h["cv"] == "fail"), None)
    return {"instances": a.instances, "chain": a.chain, "hops": hops, "problems": problems,
            "oldest_pass": oldest, "cv_fail_at": fail_at}


def _findings(rep, out: dict) -> list[dict]:
    f, cat = [], "Autenticazione"
    for d in out["dkim"]:
        tag = f"{d['domain']}"
        if d["injected"] and d["result"] == "pass":
            f.append(finding(3, cat, tr("Header aggiunti dopo la firma DKIM ({a})", a=tag),
                             tr("{a}: compaiono più volte di quante sono firmate; il programma di posta può mostrare "
                                "quello non firmato", a=", ".join(d["injected"])), "dkim"))
        if d["unsigned_body_bytes"] > 2 and d["result"] == "pass":
            f.append(finding(3, cat, tr("Testo aggiunto dopo la parte firmata (DKIM l=)", a=tag),
                             tr("{a} byte del corpo non sono coperti dalla firma di {b}", a=d["unsigned_body_bytes"], b=tag), "dkim"))
        elif d["length_tag"] is not None and d["result"] == "pass":
            f.append(finding(0, cat, tr("Firma DKIM limitata a una parte del corpo (l=)"),
                             tr("{a}: chiunque può aggiungere testo in fondo senza invalidarla", a=tag), "dkim"))
        unsigned = [h for h in d["unsigned_important"] if h in ("subject", "reply-to")]
        if unsigned and d["result"] == "pass" and d["aligned"]:
            f.append(finding(1, cat, tr("Header importanti non protetti dalla firma DKIM ({a})", a=tag),
                             ", ".join(unsigned), "dkim"))
        age = d.get("age_at_delivery")
        if d["result"] == "pass" and age is not None and age > REPLAY_DAYS * 86400:
            f.append(finding(2, cat, tr("Firma DKIM molto più vecchia della consegna (possibile replay)"),
                             tr("{a}: firmata {b} giorni prima del primo passaggio", a=tag, b=age // 86400), "dkim"))
        if d.get("signed_after_delivery"):
            f.append(finding(2, cat, tr("Firma DKIM datata dopo la consegna"),
                             tr("{a}: t= nel futuro rispetto ai Received (orologio falso o header inventati)", a=tag), "dkim"))
        rv = d.get("receiver_verdict")
        if rv == "pass" and d["result"] == "fail":
            f.append(finding(0, cat, tr("DKIM valida all'arrivo, non più valida ora ({a})", a=tag),
                             tr("il messaggio è stato modificato dopo la consegna (inoltro, antivirus, salvataggio): "
                                "l'errore DKIM pesa meno"), "dkim"))
        elif rv in ("fail", "permerror") and d["result"] == "pass":
            f.append(finding(1, cat, tr("Il server di arrivo dice DKIM {a}, la verifica di ora dice pass ({b})", a=rv, b=tag),
                             tr("Authentication-Results scritto da chi? Controlla che non sia stato aggiunto dal mittente"), "dkim"))
    arc = out.get("arc") or {}
    if arc.get("instances"):
        if arc.get("problems") and arc.get("chain") != "fail":
            f.append(finding(1, cat, tr("Catena ARC malformata"), "; ".join(arc["problems"]), "arc"))
        hops = arc.get("hops") or []
        last = hops[-1] if hops else {}
        if last.get("ams") in ("fail", "permerror") and arc.get("chain") != "fail":
            f.append(finding(1, cat, tr("Messaggio modificato dopo l'ultimo sigillo ARC"),
                             tr("la firma del messaggio (AMS) di i={a} ({b}) non è più valida", a=last.get("i"), b=last.get("sealer", "?")), "arc"))
        old = arc.get("oldest_pass")
        if old and old > 1:
            f.append(finding(0, cat, tr("Contenuto integro solo dal passaggio ARC i={a}", a=old),
                             tr("modificato fra i={a} e i={b} (di solito un footer o un oggetto riscritto da una mailing list)",
                                a=old - 1, b=old), "arc"))
        first = hops[0] if hops else {}
        saw = first.get("saw") or {}
        if saw.get("dmarc") == "fail" and not (rep.dmarc and rep.dmarc.result == "fail"):
            f.append(finding(1, cat, tr("Il primo server di inoltro aveva visto DMARC fail"),
                             tr("ARC i=1 di {a}: {b}", a=first.get("sealer", "?"),
                                b=" ".join(f"{k}={v}" for k, v in saw.items())), "arc"))
    return f
