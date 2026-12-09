# EmailSnex — analisi approfondita.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Analisi approfondita, in aggiunta a quella di base (che resta identica):

    attachments   allegati: tipo reale, macro (oletools), PDF con JavaScript, archivi annidati / con password
    authchain     DKIM e ARC: diagnosi della firma, catena ARC passaggio per passaggio
    timeline      anomalie di date e fusi orari nel percorso
    lookalike     omoglifi, punycode, typosquatting, nome visualizzato che imita mittenti fidati
    links         redirect "incartati", open redirect, QR code nelle immagini, testo del link ≠ destinazione
    htmlbody      form con credenziali, testo nascosto, pixel, script, parte testo ≠ parte HTML
    hosting       ASN: VPS / hosting, bulletproof, Tor, VPN, incoerenza fra provider dichiarato e rete
    fingerprint   impronta del programma di posta (X-Mailer, Message-ID, ordine degli header)

Ogni modulo scrive i suoi dati in `rep.deep[<sezione>]` (solo tipi JSON: finisce nell'export) e una
lista di "findings" (punti, categoria, titolo, dettaglio). `indicators.evaluate` li aggiunge agli
indicatori di base. Le verifiche online (età dei domini, certificati, redirect degli shortener) fanno
parte dei servizi esterni: partono solo con "Interroga servizi", come le altre.

Nessuna parte del messaggio viene aperta o eseguita: gli allegati sono letti come byte.
"""
from __future__ import annotations

import traceback

SECTIONS = ("attachments", "auth", "timeline", "lookalike", "links", "html", "hosting", "fingerprint", "structure")


def finding(points: int, category: str, title: str, detail: str = "", ref: str = "") -> dict:
    return {"points": int(points), "category": category, "title": title, "detail": detail, "ref": ref}


def run(rep, msg, analyzer=None, settings=None) -> None:
    """Tutta l'analisi approfondita (offline). Un errore in un modulo non ferma gli altri né l'analisi di base."""
    from . import attachments, authchain, fingerprint, hosting, htmlbody, links, lookalike, structure, timeline
    rep.deep = {"errors": []}
    protect = _protected(rep, settings)
    steps = (("attachments", lambda: attachments.analyze(rep)),
             ("auth", lambda: authchain.analyze(rep)),
             ("timeline", lambda: timeline.analyze(rep)),
             ("lookalike", lambda: lookalike.analyze(rep, protect)),
             ("links", lambda: links.analyze(rep)),
             ("html", lambda: htmlbody.analyze(rep)),
             ("hosting", lambda: hosting.analyze(rep, analyzer)),
             ("fingerprint", lambda: fingerprint.analyze(rep)),
             ("structure", lambda: structure.analyze(rep, msg)))
    for name, fn in steps:
        try:
            rep.deep[name] = fn()
        except Exception as e:  # noqa: BLE001 - mai bloccare l'analisi di base
            rep.deep[name] = {"findings": []}
            rep.deep["errors"].append(f"{name}: {type(e).__name__}: {e}")
            rep.deep.setdefault("trace", []).append(traceback.format_exc(limit=4))


def _protected(rep, settings) -> list[str]:
    """Domini da proteggere dalle imitazioni: quelli scritti in Config + il dominio dei destinatari."""
    from ..analyzer import parse_addr
    from ..domains import domain_of, org_domain
    out = []
    for d in (getattr(settings, "protect_domains", "") or "").replace(";", ",").replace(" ", ",").split(","):
        d = d.strip().lower().lstrip("@")
        if "." in d:
            out.append(org_domain(d))
    for part in (rep.to or "").split(",") + (rep.cc or "").split(","):
        d = domain_of(parse_addr(part)[1])
        if d and "." in d:
            out.append(org_domain(d))
    from ..analyzer import WEBMAIL
    return [d for d in dict.fromkeys(out) if d not in WEBMAIL]


def all_findings(rep) -> list[dict]:
    """Findings statici (calcolati durante l'analisi) + quelli che dipendono dai servizi esterni."""
    deep = getattr(rep, "deep", None) or {}
    out = []
    for name in SECTIONS:
        out += (deep.get(name) or {}).get("findings", [])
    try:
        from . import online
        out += online.findings(rep)
    except Exception as e:  # noqa: BLE001
        deep.setdefault("errors", []).append(f"online: {e}")
    return out
