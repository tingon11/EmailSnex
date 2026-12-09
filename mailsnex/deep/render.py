# EmailSnex — presentazione dell'analisi approfondita.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Le sezioni dell'analisi approfondita in una forma neutra (titoli, coppie chiave/valore, tabelle,
righe), poi trasformate in HTML per il report (e quindi il PDF) e in testo formattato per la scheda
"Approfondimento" della GUI. Così report e interfaccia mostrano esattamente le stesse cose.

Classi dei colori: ok, warn, err, dim, m (monospazio).
"""
from __future__ import annotations

import html as htmlmod

from ..i18n import tr


def _yes(v) -> str:
    return tr("sì") if v else tr("no")


def _fmt_s(sec) -> str:
    from ..received import fmt_delay
    return fmt_delay(sec).replace(" giorni", " " + tr("giorni")) if sec is not None else "—"


def sections(rep) -> list[dict]:
    """[{"title", "blocks": [("kv", [(k, v, cls)]) | ("table", headers, rows, classes) | ("lines", [(text, cls)])]}]"""
    deep = getattr(rep, "deep", None) or {}
    out = []
    if not deep:
        return out
    out += _attachments(deep.get("attachments") or {})
    out += _auth(deep.get("auth") or {})
    out += _timeline(deep.get("timeline") or {})
    out += _ages(rep)
    out += _lookalike(deep.get("lookalike") or {})
    out += _links(rep, deep.get("links") or {})
    out += _html(deep.get("html") or {})
    out += _hosting(deep.get("hosting") or {})
    out += _fingerprint(deep.get("fingerprint") or {})
    out += _structure(deep.get("structure") or {})
    errs = deep.get("errors") or []
    if errs:
        out.append({"title": tr("Errori dell'analisi approfondita"), "blocks": [("lines", [(x, "warn") for x in errs])]})
    return out


# ---------------------------------------------------------------------- sezioni
def _attachments(a: dict) -> list[dict]:
    items = a.get("items") or []
    blocks = []
    eng = a.get("engines") or {}
    blocks.append(("kv", [(tr("motore macro"), "oletools" if eng.get("oletools") else tr("controllo di base (installa oletools per l'analisi completa)"),
                           "" if eng.get("oletools") else "warn"),
                          (tr("lettore QR"), a.get("qr_engine") or tr("non installato (pip install zxing-cpp)"),
                           "" if a.get("qr_engine") else "warn"),
                          (tr("immagini controllate"), str(a.get("images_scanned", 0)), "")]))
    if a.get("passwords_in_text"):
        blocks.append(("kv", [(tr("password nel testo"), ", ".join(a["passwords_in_text"]), "warn")]))
    for it in items:
        rows = [(tr("tipo reale"), it.get("real_type") or "—", "" if it.get("ext_ok") else "err"),
                (tr("estensione"), (it.get("ext") or "—") + ("" if it.get("ext_ok") else "  ≠  " + tr("contenuto")),
                 "" if it.get("ext_ok") else "err"),
                ("SHA-256", it.get("sha256", ""), "m")]
        m = it.get("macros")
        if m:
            what = ", ".join(x for x, ok in (("VBA", m.get("vba")), ("XLM", m.get("xlm"))) if ok) or tr("nessuna")
            rows.append((tr("macro"), f"{what} · {m.get('engine', '')}" + (f" · {m.get('modules')} {tr('moduli')}" if m.get("modules") else ""),
                         "err" if (m.get("vba") or m.get("xlm")) else ""))
            if m.get("autoexec"):
                rows.append((tr("avvio automatico"), ", ".join(m["autoexec"]), "err"))
            if m.get("suspicious"):
                rows.append((tr("comandi sospetti"), ", ".join(m["suspicious"][:12]), "err"))
            if m.get("iocs"):
                rows.append(("IOC", ", ".join(m["iocs"][:10]), "warn"))
            if m.get("error"):
                rows.append((tr("errore"), m["error"], "dim"))
        o = it.get("office") or {}
        for k, label in (("remote_template", tr("modello remoto")), ("external", tr("oggetti esterni")), ("dde", "DDE")):
            if o.get(k):
                rows.append((label, "; ".join(o[k][:4]), "err"))
        if o.get("equation_editor"):
            rows.append(("Equation Editor", tr("presente (exploit noto)"), "err"))
        if o.get("embedded"):
            rows.append((tr("oggetti OLE"), str(o["embedded"]), "warn"))
        p = it.get("pdf")
        if p:
            keys = ", ".join(f"{k}×{v}" for k, v in (p.get("keys") or {}).items()) or "—"
            rows.append(("PDF", tr("{a} pagine · {b} stream · cifrato: {c}", a=p.get("pages", 0), b=p.get("streams", 0),
                                   c=_yes(p.get("encrypted"))), ""))
            rows.append((tr("azioni"), keys, "err" if any(k in keys for k in ("/JavaScript", "/JS", "/Launch")) else ""))
            if p.get("obfuscated"):
                rows.append((tr("nomi offuscati"), ", ".join(p["obfuscated"]), "err"))
            if p.get("js_in_streams"):
                rows.append(("JavaScript", tr("dentro gli stream compressi"), "err"))
            if p.get("js_snippets"):
                rows.append((tr("codice"), " | ".join(p["js_snippets"][:3]), "m"))
            if p.get("uris"):
                rows.append(("URI", "  ".join(p["uris"][:6]), "m"))
        h = it.get("html")
        if h:
            rows.append(("HTML", tr("form {a} · password {b} · redirect {c} · smuggling {d}", a=_yes(h.get("form")),
                                    b=_yes(h.get("password_field")), c=_yes(h.get("redirect")), d=_yes(h.get("smuggling"))),
                         "err" if h.get("smuggling") or h.get("password_field") else ""))
        if it.get("script", {}).get("keywords"):
            rows.append(("script", ", ".join(it["script"]["keywords"]), "err"))
        if it.get("lnk"):
            ln = it["lnk"]
            rows.append(("LNK", f"{ln.get('target', '')} {ln.get('arguments', '')}".strip() or "—", "err"))
        ar = it.get("archive")
        if ar:
            rows.append((tr("archivio"), tr("{a} · cifrato: {b}{c} · {d} file", a=ar.get("format", "").upper(),
                                            b=_yes(ar.get("encrypted")), c=" (AES)" if ar.get("aes") else "",
                                            d=len(ar.get("entries", []))), "err" if ar.get("encrypted") else ""))
            if ar.get("password"):
                rows.append((tr("password trovata"), ar["password"], "warn"))
            if not ar.get("listed", True):
                rows.append(("", tr("contenuto non elencabile senza estrarre l'archivio"), "dim"))
        blocks.append(("sub", it.get("filename", "?")))
        blocks.append(("kv", rows))
        if ar and ar.get("entries"):
            trows, cls = [], []
            for e in ar["entries"][:80]:
                flags = []
                if e.get("encrypted"):
                    flags.append(tr("cifrato"))
                if e.get("dangerous_name"):
                    flags.append(tr("nome pericoloso"))
                if e.get("ext_ok") is False:
                    flags.append(tr("estensione falsa"))
                if (e.get("macros") or {}).get("vba"):
                    flags.append("macro")
                if (e.get("script") or {}).get("keywords"):
                    flags.append("script: " + ", ".join(e["script"]["keywords"][:3]))
                trows.append([e.get("path", ""), e.get("type", "") or "—", f"{e.get('size', 0):,}".replace(",", "."),
                              e.get("sha256", "") or "—", "; ".join(flags) or "—"])
                cls.append("err" if flags else "")
            blocks.append(("table", [tr("file nell'archivio"), tr("tipo"), "byte", "SHA-256", tr("note")], trows, cls))
    qr = a.get("qr") or []
    if qr:
        blocks.append(("sub", tr("Codici QR")))
        blocks.append(("table", [tr("dove"), tr("contenuto")], [[q["where"], q["data"]] for q in qr], ["err"] * len(qr)))
    if not items and not qr:
        blocks.append(("lines", [(tr("nessun allegato"), "dim")]))
    return [{"title": tr("Allegati in profondità"), "blocks": blocks}]


def _auth(a: dict) -> list[dict]:
    blocks = []
    for d in a.get("dkim") or []:
        res = d.get("result", "")
        rows = [(tr("esito"), res, {"pass": "ok", "fail": "err"}.get(res, "warn")),
                (tr("firma crittografica"), "—" if d.get("signature_ok") is None else (tr("valida") if d["signature_ok"] else tr("non valida")),
                 "" if d.get("signature_ok") is None else "ok" if d["signature_ok"] else "err"),
                (tr("hash del corpo"), "—" if d.get("body_ok") is None else (tr("corrisponde") if d["body_ok"] else tr("diverso")),
                 "" if d.get("body_ok") is None else "ok" if d["body_ok"] else "err"),
                (tr("allineata al From"), _yes(d.get("aligned")), "ok" if d.get("aligned") else "warn"),
                (tr("algoritmo"), f"{d.get('algorithm', '')} · {d.get('canon', '')}" + (f" · {d['key_bits']} bit" if d.get("key_bits") else ""), "")]
        if d.get("injected"):
            rows.append((tr("header aggiunti dopo"), ", ".join(d["injected"]), "err"))
        if d.get("unsigned_important"):
            rows.append((tr("header non firmati"), ", ".join(d["unsigned_important"]), "warn"))
        if d.get("oversigned"):
            rows.append((tr("protetti da aggiunte"), ", ".join(d["oversigned"]), "ok"))
        if d.get("length_tag") is not None:
            rows.append(("l=", tr("{a} byte firmati · {b} non firmati", a=d["length_tag"], b=d.get("unsigned_body_bytes", 0)),
                         "err" if d.get("unsigned_body_bytes") else "warn"))
        if d.get("age_at_delivery") is not None:
            rows.append((tr("età alla consegna"), _fmt_s(d["age_at_delivery"]), "warn" if d["age_at_delivery"] > 7 * 86400 else ""))
        if d.get("receiver_verdict"):
            rows.append((tr("verdetto all'arrivo"), d["receiver_verdict"], ""))
        blocks.append(("sub", f"DKIM d={d.get('domain', '')} s={d.get('selector', '')}"))
        blocks.append(("kv", rows))
    arc = a.get("arc") or {}
    if arc.get("instances"):
        blocks.append(("sub", tr("Catena ARC passaggio per passaggio")))
        rows, cls = [], []
        for h in arc.get("hops", []):
            saw = " ".join(f"{k}={v}" for k, v in (h.get("saw") or {}).items()) or "—"
            rows.append([f"i={h.get('i')}", f"{h.get('sealer', '')} (s={h.get('selector', '')})", h.get("seal", ""),
                         h.get("cv", ""), str(h.get("ams", "")), saw, h.get("when", "")])
            cls.append("err" if h.get("seal") == "fail" or h.get("cv") == "fail" else "warn" if h.get("ams") not in ("pass",) else "")
        blocks.append(("table", ["#", tr("sigillato da"), "AS", "cv", "AMS", tr("cosa ha visto"), tr("quando (UTC)")], rows, cls))
        kv = [(tr("catena"), arc.get("chain", ""), "ok" if arc.get("chain") == "pass" else "err"),
              (tr("integro da"), f"i={arc['oldest_pass']}" if arc.get("oldest_pass") else tr("nessun passaggio"),
               "ok" if arc.get("oldest_pass") == 1 else "warn")]
        if arc.get("problems"):
            kv.append((tr("problemi"), "; ".join(arc["problems"]), "err"))
        blocks.append(("kv", kv))
    if not blocks:
        blocks.append(("lines", [(tr("nessuna firma DKIM o ARC"), "dim")]))
    return [{"title": tr("Firme DKIM e catena ARC"), "blocks": blocks}]


def _timeline(t: dict) -> list[dict]:
    ev = t.get("events") or []
    if not ev:
        return [{"title": tr("Cronologia"), "blocks": [("lines", [(tr("nessuna data nel messaggio"), "dim")])]}]
    rows = [[e["when"][:19].replace("T", " "), e["what"], e.get("offset", ""), str(e.get("source", ""))[:70],
             _fmt_s(e.get("delay")) if e.get("delay") is not None else ""] for e in ev]
    cls = ["err" if (e.get("delay") or 0) < -60 else "warn" if (e.get("delay") or 0) > 86400 else "" for e in ev]
    blocks = [("table", [tr("quando (UTC)"), tr("cosa"), tr("fuso"), tr("server / fonte"), tr("ritardo")], rows, cls)]
    if t.get("span_s") is not None:
        blocks.append(("kv", [(tr("dal primo all'ultimo passaggio"), _fmt_s(t["span_s"]), "")]))
    return [{"title": tr("Cronologia"), "blocks": blocks}]


def _ages(rep) -> list[dict]:
    from .online import domain_ages
    rows = domain_ages(rep)
    if not rows:
        return [{"title": tr("Età dei domini e certificati"), "blocks": [("lines", [(
            tr("premi 'Interroga servizi' per l'età dei domini (RDAP / WHOIS) e i certificati (crt.sh)"), "dim")])]}]
    trows, cls = [], []
    for r in rows:
        age = f"{r['age_days']} " + tr("giorni") if r.get("age_days") is not None else "—"
        if r.get("age_at_send") is not None and r.get("age_days") is not None and r["age_at_send"] < 365 and \
                r["age_days"] - r["age_at_send"] >= 2:
            age += " · " + tr("{a} giorni all'invio", a=r["age_at_send"])
        cert = f"{r['first_cert']} ({r['cert_age_days']} {tr('giorni')}, {r['certs']})" if r.get("first_cert") else \
            (tr("nessuno") if r.get("certs") == 0 else "—")
        trows.append([r["domain"], (r["created"] or "—") + f" · {age}", r.get("source", ""), r.get("registrar", "")[:40], cert])
        cls.append("err" if "suspicious" in (r.get("rdap_verdict"), r.get("crt_verdict")) or
                   (r.get("age_at_send") is not None and 0 <= r["age_at_send"] < 30) else "")
    return [{"title": tr("Età dei domini e certificati"),
             "blocks": [("table", [tr("dominio"), tr("registrato"), tr("fonte"), "registrar", tr("primo certificato HTTPS")], trows, cls)]}]


def _lookalike(lk: dict) -> list[dict]:
    blocks = []
    if lk.get("protected"):
        blocks.append(("kv", [(tr("domini protetti"), ", ".join(lk["protected"]), "")]))
    rows = [[r["where"], r["domain"] + (f" ({r['unicode']})" if r.get("unicode") else ""), r.get("imitates") or "—",
             r.get("how") or ("—" if not r.get("mixed_script") else tr("alfabeti misti: {a}", a=", ".join(r.get("scripts", []))))]
            for r in lk.get("domains", [])]
    if rows:
        blocks.append(("table", [tr("dove"), tr("dominio"), tr("imita"), tr("come")], rows, ["err"] * len(rows)))
    dn = lk.get("display_name") or {}
    if dn.get("name"):
        kv = [(tr("nome visualizzato"), dn["name"], "")]
        if dn.get("invisible"):
            kv.append((tr("caratteri invisibili"), str(dn["invisible"]), "err"))
        if dn.get("homoglyph_brand"):
            kv.append((tr("marchio con omoglifi"), dn["homoglyph_brand"], "err"))
        if dn.get("protected_org"):
            kv.append((tr("imita"), dn["protected_org"], "err"))
        if dn.get("role"):
            kv.append((tr("ruolo aziendale"), dn["role"], "warn"))
        if dn.get("self_sent"):
            kv.append((tr("mittente = destinatario"), tr("sì"), "warn"))
        blocks.append(("kv", kv))
    if not rows:
        blocks.append(("lines", [(tr("nessun dominio che ne imita un altro"), "ok")]))
    return [{"title": tr("Domini e mittenti che ne imitano altri"), "blocks": blocks}]


def _links(rep, lk: dict) -> list[dict]:
    blocks = []
    if lk.get("unwrapped"):
        rows = [[u["url"][:120], " → ".join(c["via"] for c in u["chain"]), u["final"][:160],
                 "; ".join([tr(n) for n in u.get("notes", [])] + ([u["lookalike"]] if u.get("lookalike") else [])) or "—"] for u in lk["unwrapped"][:40]]
        blocks.append(("sub", tr("Redirect leggibili senza aprire il link")))
        blocks.append(("table", [tr("link"), tr("passa da"), tr("destinazione"), tr("note")], rows,
                       ["err" if r[3] != "—" else "" for r in rows]))
    red = [(k.split(":", 1)[1], v["Redirect"]) for k, v in (rep.intel or {}).items() if "Redirect" in v]
    if red:
        rows = [[u[:120], str(len(r.get("hops", []))), r.get("final", r.get("summary", ""))[:160], "; ".join(r.get("problems", [])) or "—"]
                for u, r in red]
        blocks.append(("sub", tr("Shortener risolti (la pagina finale non è stata aperta)")))
        blocks.append(("table", [tr("link"), tr("passaggi"), tr("destinazione"), tr("note")], rows,
                       ["err" if r[3] != "—" else "" for r in rows]))
    if lk.get("extra_urls"):
        rows = [[e["source"], e["url"][:160], "; ".join([tr(n) for n in e.get("notes", []) if "http)" not in n] +
                                                        ([e["lookalike"]] if e.get("lookalike") else [])) or "—"]
                for e in lk["extra_urls"][:40]]
        blocks.append(("sub", tr("Indirizzi fuori dal corpo (QR code, PDF, HTML allegati)")))
        blocks.append(("table", [tr("fonte"), "URL", tr("note")], rows, ["err" if r[2] != "—" else "warn" for r in rows]))
    kv = []
    if lk.get("brand_text"):
        kv += [(tr("testo con marchio"), f"«{b['text'][:60]}» → {b['host']}", "warn") for b in lk["brand_text"][:5]]
    if lk.get("downloads"):
        kv += [(tr("scarica file"), d["url"][:160], "err") for d in lk["downloads"][:5]]
    if lk.get("file_share"):
        kv += [(tr("condivisione file"), s["url"][:160], "warn") for s in lk["file_share"][:5]]
    if kv:
        blocks.append(("kv", kv))
    if not blocks:
        blocks.append(("lines", [(tr("nessun redirect, QR code o link particolare"), "dim")]))
    return [{"title": tr("Link: redirect, QR code e destinazioni"), "blocks": blocks}]


def _html(h: dict) -> list[dict]:
    if not h.get("has_html"):
        return [{"title": tr("Corpo HTML"), "blocks": [("lines", [(tr("il messaggio non ha una parte HTML"), "dim")])]}]
    kv = []
    for fm in h.get("forms", []):
        kv.append((tr("modulo"), tr("{a} → {b} · campi: {c}", a=(fm.get("method") or "?").upper(), b=fm.get("action") or "—",
                                    c=", ".join(i["type"] for i in fm.get("inputs", [])) or "—"), "err" if fm.get("credential") else "warn"))
    hid = h.get("hidden") or {}
    kv.append((tr("testo nascosto"), tr("{a} caratteri · {b}", a=hid.get("chars", 0),
                                         b=", ".join(f"{k}×{v}" for k, v in (hid.get("techniques") or {}).items()) or "—"),
               "warn" if hid.get("chars", 0) > 300 else ""))
    for s in hid.get("samples", [])[:3]:
        kv.append(("", "«" + s[:160] + "»", "dim"))
    if h.get("zero_width"):
        kv.append((tr("caratteri invisibili"), str(h["zero_width"]), "err" if h["zero_width"] >= 5 else "warn"))
    t = h.get("tracking") or {}
    kv.append((tr("tracciamento"), tr("{a} pixel · {b} immagini remote · {c} sfondi CSS", a=t.get("pixels", 0),
                                      b=t.get("remote_images", 0), c=t.get("css_images", 0)), ""))
    if t.get("tracker_domains"):
        kv.append((tr("servizi"), ", ".join(t["tracker_domains"]), "dim"))
    sc = h.get("scripts") or {}
    kv.append(("JavaScript", tr("{a} script · {b} esterni · eventi {c}", a=sc.get("inline", 0), b=len(sc.get("external", [])),
                                c=", ".join(f"{k}×{v}" for k, v in (sc.get("events") or {}).items()) or "—"),
               "err" if sc.get("obfuscation") else "warn" if sc.get("inline") or sc.get("events") else ""))
    if sc.get("obfuscation"):
        kv.append((tr("offuscamento"), ", ".join(sc["obfuscation"]), "err"))
    if h.get("meta_refresh"):
        kv.append(("meta refresh", h["meta_refresh"], "err"))
    if h.get("base_href"):
        kv.append(("<base>", h["base_href"], "warn"))
    tv = h.get("text_vs_html") or {}
    if tv.get("has_text_part"):
        sim = tv.get("similarity")
        kv.append((tr("testo vs HTML"), (f"{round(sim * 100)}% " + tr("parole in comune")) if sim is not None else "—",
                   "warn" if sim is not None and sim < 0.15 else ""))
        if tv.get("only_in_html_hosts") or tv.get("only_in_text_hosts"):
            kv.append(("", tr("solo HTML: {a} · solo testo: {b}", a=", ".join(tv.get("only_in_html_hosts", [])) or "—",
                              b=", ".join(tv.get("only_in_text_hosts", [])) or "—"), "dim"))
    else:
        kv.append((tr("testo vs HTML"), tr("nessuna parte di solo testo"), "dim"))
    return [{"title": tr("Corpo HTML"), "blocks": [("kv", kv)]}]


def _hosting(h: dict) -> list[dict]:
    ips = h.get("ips") or []
    blocks = []
    if ips:
        roles = {"origin": tr("origine"), "sender": tr("server di invio"), "relay": tr("passaggio"),
                 "recipient": tr("destinatario"), "header": "header", "link": "link"}
        rows = [[x["ip"], ", ".join(roles.get(r, r) for r in x.get("roles", [])), f"AS{x['asn']}" if x.get("asn") else "—",
                 x.get("org", "")[:40], x.get("country", ""), x.get("label") or "—"] for x in ips]
        cls = ["err" if x.get("class") in ("tor", "drop", "bulletproof") else "warn" if x.get("class") in ("vpn", "hosting") else
               "ok" if x.get("class") == "mail" else "" for x in ips]
        blocks.append(("table", ["IP", tr("ruolo"), "ASN", tr("organizzazione"), tr("paese"), tr("tipo di rete")], rows, cls))
    for c in h.get("claims", []):
        blocks.append(("kv", [(tr("Received {a}", a=c["hop"]), tr("si presenta come {a} ({b}) ma l'IP {c} è di {d}", a=c["claims"],
                                                                   b=c["name"], c=c["ip"], d=c.get("org") or c.get("asn")), "err")]))
    blocks.append(("kv", [("ASN-DROP", tr("{a} reti", a=h["asndrop"]) if h.get("asndrop") else
                           tr("non scaricato (Config → liste di reputazione)"), "" if h.get("asndrop") else "dim")]))
    return [{"title": tr("Reti e hosting degli IP"), "blocks": blocks}]


def _fingerprint(fp: dict) -> list[dict]:
    if not fp:
        return []
    kv = [("X-Mailer", fp.get("x_mailer") or "—", ""), ("User-Agent", fp.get("user_agent") or "—", ""),
          (tr("programma dichiarato"), fp.get("claimed") or "—", ""),
          (tr("formato del Message-ID"), fp.get("message_id_kind") or tr("non riconosciuto"), ""),
          (tr("ordine degli header"), " · ".join(fp.get("header_order", [])[:14]), "m")]
    if fp.get("freemail_mid_ok") is not None:
        kv.append((tr("Message-ID della webmail"), tr("compatibile") if fp["freemail_mid_ok"] else tr("non compatibile"),
                   "ok" if fp["freemail_mid_ok"] else "err"))
    for n in fp.get("notes", []):
        kv.append(("", n, "warn"))
    return [{"title": tr("Impronta del programma di posta"), "blocks": [("kv", kv)]}]


def _structure(s: dict) -> list[dict]:
    if not s:
        return []
    kv = []
    for v in s.get("receiver_verdict", []):
        kv.append((tr("verdetto antispam all'arrivo"), v[:200], "err"))
    for v in s.get("forged_received", []):
        kv.append((tr("Received falso"), v[:200], "err"))
    for v in s.get("forged_headers", []):
        kv.append((tr("header falsificato"), v[:200], "err"))
    for v in s.get("extra_delivered_to", []):
        kv.append(("Delivered-To", v, "warn"))
    for v in s.get("trust_claims", []):
        kv.append((tr("si dichiara fidato"), v[:160], "warn"))
    for n, vs in (s.get("duplicates") or {}).items():
        kv.append((tr("ripetuto"), f"{n}: " + " / ".join(x[:50] for x in vs), "warn"))
    m = s.get("mime") or {}
    if m.get("bad_cte"):
        kv.append(("Content-Transfer-Encoding", ", ".join(m["bad_cte"]), "err"))
    if m.get("digest_html"):
        kv.append(("multipart/digest", tr("usato per parti di testo o HTML"), "warn"))
    if m.get("boundary"):
        kv.append(("boundary", m["boundary"], "warn"))
    for v in s.get("obsolete_crypto", []):
        kv.append((tr("crittografia obsoleta"), v, "warn"))
    for v in s.get("per_recipient_dkim", []):
        kv.append((tr("DKIM usa e getta"), v, "warn"))
    for d, w in (s.get("bad_tld") or {}).items():
        kv.append((tr("estensione inesistente"), f"{d} ({', '.join(w)})", "err"))
    for v in s.get("tz_mismatch", []):
        kv.append((tr("fuso contraddittorio"), v, "warn"))
    if not kv:
        return [{"title": tr("Struttura del messaggio"), "blocks": [("lines", [(tr("nessuna anomalia negli header e nel MIME"), "ok")])]}]
    return [{"title": tr("Struttura del messaggio"), "blocks": [("kv", kv)]}]


# ====================================================================== HTML
def to_html(rep) -> str:
    e = htmlmod.escape
    secs = sections(rep)
    if not secs:
        return ""
    o = [f"<h2>{e(tr('Analisi approfondita'))}</h2><div class=\"deep\">"]
    for s in secs:
        o.append(f"<h3>{e(s['title'])}</h3>")
        for b in s["blocks"]:
            if b[0] == "sub":
                o.append(f'<div class="dim" style="margin:8px 0 4px"><b>{e(b[1])}</b></div>')
            elif b[0] == "kv":
                o.append('<div class="kv">' + "".join(f'<b>{e(k)}</b><span class="{c}">{e(str(v))}</span>' for k, v, c in b[1]) + "</div>")
            elif b[0] == "table":
                _t, heads, rows, cls = b
                o.append("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in heads) + "</tr></thead><tbody>")
                for r, c in zip(rows, cls):
                    o.append(f'<tr class="{c}">' + "".join(f"<td>{e(str(x))}</td>" for x in r) + "</tr>")
                o.append("</tbody></table>")
            elif b[0] == "lines":
                o += [f'<p class="{c}">{e(t)}</p>' for t, c in b[1]]
    o.append("</div>")
    return "".join(o)


# ====================================================================== GUI (RichText)
def to_richtext(rep, rt) -> None:
    secs = sections(rep)
    if not secs:
        rt.line(tr("Analisi approfondita non disponibile per questa email."), "dim")
        return
    for n, s in enumerate(secs):
        if n:
            rt.line()
        rt.h(s["title"])
        for b in s["blocks"]:
            if b[0] == "sub":
                rt.put("\n" + b[1] + "\n", "v")
            elif b[0] == "kv":
                w = max([22] + [len(k) + 2 for k, _v, _c in b[1]])
                for k, v, c in b[1]:
                    rt.kv(k, v, c or "v", width=w)
            elif b[0] == "table":
                _t, heads, rows, cls = b
                rt.put("  " + "  ·  ".join(heads) + "\n", "k")
                for r, c in zip(rows, cls):
                    rt.put("  " + "  ·  ".join(str(x) for x in r) + "\n", *((c,) if c else ("soft",)), "hang")
            elif b[0] == "lines":
                for t, c in b[1]:
                    rt.line(t, c or "v")
