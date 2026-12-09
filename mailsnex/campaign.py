# EmailSnex — confronto fra più email: campagne e infrastrutture comuni.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Mette a confronto i report di più email e trova quello che hanno in comune: stessi IP o reti di
invio, stessi domini e URL nei link, stessi allegati (hash, anche dentro gli archivi), stesso Reply-To,
stessa firma DKIM, stesso programma di invio, oggetti e testi quasi uguali, stesso modello HTML.

Ogni elemento in comune ha un peso; due email con abbastanza peso in comune finiscono nello stesso
gruppo (probabile stessa campagna o stessa infrastruttura).
"""
from __future__ import annotations

import hashlib
import html as htmlmod
import os
import re
from html.parser import HTMLParser

from . import __version__, risk
from .domains import BRAND_OWNED, domain_of, org_domain
from .i18n import language, tr

WEIGHT = {"hash": 5, "reply_to": 4, "url": 3, "qr": 4, "body": 3, "ip": 3, "from": 2, "link_domain": 2, "dkim": 2,
          "html": 2, "subject": 2, "msgid_domain": 1, "mailer": 1, "asn": 1, "from_name": 1, "return_path_domain": 1,
          # dall'analisi approfondita
          "form_action": 4, "final_dest": 3, "url_path": 3, "header_ip": 3, "link_ip": 2, "dkim_org": 2,
          "header_order": 1, "forged": 2, "list_unsub": 2, "tracker": 1, "bad_tld": 1}
LABEL = {"hash": "allegato (SHA-256)", "reply_to": "Reply-To", "url": "URL", "qr": "URL in un codice QR",
         "body": "testo quasi identico", "ip": "IP di invio", "from": "mittente", "link_domain": "dominio dei link",
         "dkim": "firma DKIM (d= / s=)", "html": "stesso modello HTML", "subject": "oggetto simile",
         "msgid_domain": "dominio del Message-ID", "mailer": "programma di invio", "asn": "rete di invio (ASN)",
         "from_name": "nome del mittente", "return_path_domain": "dominio Return-Path",
         "form_action": "modulo che invia i dati a", "final_dest": "destinazione finale dei link",
         "url_path": "stesso percorso nei link (stesso kit)", "header_ip": "IP negli header (X-Originating-IP…)",
         "link_ip": "server che ospita i link", "dkim_org": "dominio della firma DKIM",
         "header_order": "stesso ordine degli header (stesso programma)", "forged": "stessi header falsificati",
         "list_unsub": "dominio di List-Unsubscribe", "tracker": "pixel di tracciamento", "bad_tld": "estensione inventata"}
GROUP_MIN = 4
COMMON = {"google.com", "gmail.com", "microsoft.com", "outlook.com", "office.com", "apple.com", "facebook.com",
          "linkedin.com", "twitter.com", "x.com", "instagram.com", "youtube.com", "w3.org", "schema.org", "gstatic.com",
          "googleapis.com", "cloudfront.net", "amazonaws.com", "akamaihd.net", "wikipedia.org",
          # servizi di invio e di tracciamento dei clic: li usano migliaia di mittenti diversi, non legano due email
          "pstmrk.it", "mtasv.net", "postmarkapp.com", "sendgrid.net", "sendgrid.com", "list-manage.com", "mcusercontent.com",
          "mailchimp.com", "mcsv.net", "awstrack.me", "amazonses.com", "mailgun.org", "mailgun.net", "sparkpostmail.com",
          "hubspotlinks.com", "hs-sites.com", "hubspot.com", "exacttarget.com", "mjt.lu", "mailjet.com", "sendibt2.com",
          "sendibt3.com", "brevo.com", "sendinblue.com", "klclick.com", "klaviyo.com", "rs6.net", "constantcontact.com",
          "createsend.com", "cmail19.com", "cmail20.com", "mandrillapp.com", "ct.sendgrid.net", "googleusercontent.com",
          "yusercontent.com", "cloudinary.com"} | set(BRAND_OWNED)
BIG_ASN = {"AS15169", "AS8075", "AS16509", "AS14618", "AS36646", "AS26101", "AS714", "AS13335"}


class _Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[str] = []

    def handle_starttag(self, tag, attrs):
        if len(self.tags) < 3000:
            self.tags.append(tag)


def _simhash(text: str) -> int:
    words = re.findall(r"[^\W\d_]{3,}", (text or "").lower())
    if len(words) < 8:
        return 0
    v = [0] * 64
    for i in range(len(words) - 2):
        h = int(hashlib.md5(" ".join(words[i:i + 3]).encode()).hexdigest()[:16], 16)
        for b in range(64):
            v[b] += 1 if h >> b & 1 else -1
    return sum(1 << b for b in range(64) if v[b] > 0)


def _subject_key(s: str) -> set[str]:
    s = re.sub(r"(?i)^((re|fw|fwd|r|i|aw|wg|tr|sv|vs)\s*:\s*)+", "", s or "")
    return set(re.findall(r"[^\W\d_]{3,}", s.lower()))


def features(rep) -> dict[str, set]:
    f: dict[str, set] = {k: set() for k in WEIGHT}
    if rep.from_addr:
        f["from"].add(rep.from_addr.lower())
    if rep.from_name:
        f["from_name"].add(re.sub(r"\s+", " ", rep.from_name.strip().lower()))
    if rep.reply_to and rep.reply_to.lower() != (rep.from_addr or "").lower():
        f["reply_to"].add(rep.reply_to.lower())
    if rep.return_path and domain_of(rep.return_path):
        f["return_path_domain"].add(org_domain(domain_of(rep.return_path)))
    for n in rep.nodes:
        if n.ip and n.public and n.role in ("origin", "sender"):
            f["ip"].add(n.ip)
            if n.asn and n.asn not in BIG_ASN:
                f["asn"].add(f"{n.asn} {n.org}".strip())
    for ln in rep.content.links:
        if ln.host and ln.scheme in ("http", "https") and ln.source != "image":
            od = org_domain(ln.host)
            if od and od not in COMMON:
                f["link_domain"].add(od)
                f["url"].add(re.sub(r"[?#].*$", "", ln.url.lower()))
    for a in rep.content.attachments:
        if a.size:
            f["hash"].add(a.sha256)
    deep = rep.deep or {}
    for h in (deep.get("attachments") or {}).get("hashes", []):
        f["hash"].add(h["sha256"])
    for e in (deep.get("links") or {}).get("extra_urls", []):
        if e.get("source") == "QR":
            f["qr"].add(re.sub(r"[?#].*$", "", e["url"].lower()))
    for d in rep.dkim:
        if d.domain:
            f["dkim"].add(f"d={d.domain} s={d.selector}")
    if rep.mailer:
        f["mailer"].add(rep.mailer.strip().lower())
    m = re.search(r"@([^>\s]+)>?$", rep.message_id or "")
    if m and org_domain(m.group(1)) not in COMMON | {org_domain(rep.from_domain or "")}:
        f["msgid_domain"].add(org_domain(m.group(1)))
    # --- elementi dell'analisi approfondita
    for d in rep.dkim:
        if d.domain and org_domain(d.domain) not in COMMON:
            f["dkim_org"].add(org_domain(d.domain))
    for u in (deep.get("links") or {}).get("unwrapped", []):
        fh = re.sub(r"^https?://([^/?#]+).*$", r"\1", (u.get("final") or "").lower())
        if fh and org_domain(fh) not in COMMON:
            f["final_dest"].add(org_domain(fh))
    for _k, v in (rep.intel or {}).items():
        r = v.get("Redirect") or {}
        if r.get("final_host") and org_domain(r["final_host"]) not in COMMON:
            f["final_dest"].add(org_domain(r["final_host"]))
    for ln in rep.content.links:
        if ln.scheme in ("http", "https") and ln.source != "image" and org_domain(ln.host or "") not in COMMON:
            path = re.sub(r"^https?://[^/]+", "", re.sub(r"[?#].*$", "", ln.url)).lower()
            if len(path) >= 8 and path.count("/") >= 1 and not re.fullmatch(r"/(index\.\w+|home|login)?/?", path):
                f["url_path"].add(path[:120])
    for fm in (deep.get("html") or {}).get("forms", []):
        if fm.get("action_host"):
            f["form_action"].add(fm["action_host"].lower())
    for h in (deep.get("html") or {}).get("tracking", {}).get("pixel_hosts", []):
        if org_domain(h) not in COMMON:
            f["tracker"].add(org_domain(h))
    for n in getattr(rep, "extra_nodes", []) or []:
        if not (n.ip and n.public):
            continue
        if n.role == "header" and (n.asn or "") not in BIG_ASN:
            f["header_ip"].add(n.ip)
        elif n.role == "link" and (n.asn or "") not in BIG_ASN:
            f["link_ip"].add(n.ip)
    order = [h for h in (deep.get("fingerprint") or {}).get("header_order", [])]
    if len(order) >= 6:
        f["header_order"].add(" · ".join(order[:14]))
    st = deep.get("structure") or {}
    forged = sorted({x.split(":", 1)[0].lower() for x in st.get("forged_headers", [])} |
                    ({"received"} if st.get("forged_received") else set()))
    if forged:
        f["forged"].add(", ".join(forged))
    for d, where in (st.get("bad_tld") or {}).items():
        f["bad_tld"].add("." + d.rsplit(".", 1)[-1])
    for d, where in (st.get("bad_tld") or {}).items():
        if "List-Unsubscribe" in where:
            f["list_unsub"].add(org_domain(d))
    lu = ""
    try:
        lu = next((v for k, v in rep.headers if k.lower() == "list-unsubscribe"), "")
    except Exception:  # noqa: BLE001
        pass
    for h in re.findall(r"https?://([^/>\s:]+)", lu or ""):
        if org_domain(h.lower()) not in COMMON:
            f["list_unsub"].add(org_domain(h.lower()))
    if rep.content.html:
        p = _Tags()
        try:
            p.feed(rep.content.html)
        except Exception:  # noqa: BLE001
            pass
        if len(p.tags) >= 15:
            f["html"].add(hashlib.sha1(" ".join(p.tags).encode()).hexdigest()[:16])
    return f


def compare(reps: list) -> dict:
    feats = [features(r) for r in reps]
    sims = [_simhash(r.content.text or "") for r in reps]
    subs = [_subject_key(r.subject) for r in reps]
    shared: dict[tuple[str, str], set[int]] = {}
    for i, fe in enumerate(feats):
        for k, vals in fe.items():
            for v in vals:
                shared.setdefault((k, v), set()).add(i)
    pairs = {}
    n = len(reps)

    def bump(i, j, k, v):
        key = (min(i, j), max(i, j))
        p = pairs.setdefault(key, {"score": 0, "reasons": []})
        p["score"] += WEIGHT[k]
        p["reasons"].append(f"{tr(LABEL[k])}: {v}")
    rows = []
    for (k, v), idx in shared.items():
        if len(idx) < 2:
            continue
        rows.append({"kind": k, "label": tr(LABEL[k]), "value": v, "emails": sorted(idx), "weight": WEIGHT[k]})
        idx = sorted(idx)
        for a in range(len(idx)):
            for b in range(a + 1, len(idx)):
                bump(idx[a], idx[b], k, v)
    for i in range(n):
        for j in range(i + 1, n):
            if sims[i] and sims[j] and bin(sims[i] ^ sims[j]).count("1") <= 6:
                bump(i, j, "body", tr("{a} bit diversi su 64", a=bin(sims[i] ^ sims[j]).count("1")))
                rows.append({"kind": "body", "label": tr(LABEL["body"]), "value": f"#{i + 1} ~ #{j + 1}", "emails": [i, j],
                             "weight": WEIGHT["body"]})
            a, b = subs[i], subs[j]
            if a and b and len(a & b) / len(a | b) >= 0.7 and not feats[i]["from"] & feats[j]["from"] or \
                    (a and b and a == b):
                bump(i, j, "subject", f"«{reps[i].subject[:60]}» ~ «{reps[j].subject[:60]}»")
                rows.append({"kind": "subject", "label": tr(LABEL["subject"]), "value": reps[i].subject[:80],
                             "emails": [i, j], "weight": WEIGHT["subject"]})
    # gruppi (union-find sulle coppie con abbastanza peso)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for (i, j), p in pairs.items():
        if p["score"] >= GROUP_MIN:
            parent[find(i)] = find(j)
    groups: dict[int, list[int]] = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(i)
    clusters = sorted((g for g in groups.values() if len(g) > 1), key=lambda g: -len(g))
    rows.sort(key=lambda r: (-r["weight"], -len(r["emails"]), r["kind"]))
    return {
        "emails": [{"n": i + 1, "file": r.source.name, "subject": r.subject, "from": r.from_addr, "date": r.date,
                    "score": r.score, "level": r.level} for i, r in enumerate(reps)],
        "shared": rows,
        "pairs": [{"a": i + 1, "b": j + 1, "score": p["score"], "reasons": p["reasons"][:12]}
                  for (i, j), p in sorted(pairs.items(), key=lambda kv: -kv[1]["score"])],
        "clusters": [[i + 1 for i in g] for g in clusters],
    }


# ====================================================================== report HTML del confronto
def build_html(result: dict) -> str:
    from .report import CSS
    e = htmlmod.escape
    o = [f'<!doctype html><html lang="{language()}"><head><meta charset="utf-8"><title>EmailSnex · {e(tr("confronto fra email"))}</title>'
         f"<style>{CSS}</style></head><body><main>",
         f'<header><div><h1>Email<b>Snex</b> · {e(tr("confronto fra email"))}</h1><div class="dim">'
         f'{e(tr("{a} email · {b} gruppi", a=len(result["emails"]), b=len(result["clusters"])))}</div></div>'
         f'<div class="meta">EmailSnex v{e(__version__)}</div></header>']
    o.append(f"<h2>{e(tr('Email'))}</h2><table><thead><tr><th class=n>#</th><th>{e(tr('oggetto'))}</th><th>{e(tr('da'))}</th>"
             f"<th>{e(tr('data'))}</th><th class=n>{e(tr('pericolosità'))}</th></tr></thead><tbody>")
    for m in result["emails"]:
        o.append(f'<tr><td class="n">{m["n"]}</td><td>{e(m["subject"] or "")}<div class="why">{e(m["file"])}</div></td>'
                 f'<td>{e(m["from"] or "")}</td><td class="m">{e(m["date"] or "")}</td>'
                 f'<td class="n" style="color:{risk.color_of(m["level"])}">{m["level"]}/5 · {m["score"]}</td></tr>')
    o.append("</tbody></table>")
    o.append(f"<h2>{e(tr('Gruppi (probabile stessa campagna o infrastruttura)'))}</h2>")
    if result["clusters"]:
        for k, g in enumerate(result["clusters"], 1):
            o.append(f"<p><b>{e(tr('Gruppo {a}', a=k))}</b>: " + ", ".join(f"#{i}" for i in g) + "</p>")
    else:
        o.append(f'<p class="dim">{e(tr("nessun gruppo: le email non hanno abbastanza elementi in comune"))}</p>')
    o.append(f"<h2>{e(tr('Elementi in comune'))} ({len(result['shared'])})</h2>")
    if result["shared"]:
        o.append(f"<table><thead><tr><th>{e(tr('tipo'))}</th><th>{e(tr('valore'))}</th><th>{e(tr('email'))}</th>"
                 f"<th class=n>{e(tr('peso'))}</th></tr></thead><tbody>")
        for r in result["shared"]:
            o.append(f'<tr><td>{e(r["label"])}</td><td class="m">{e(str(r["value"])[:300])}</td>'
                     f'<td>{", ".join("#" + str(i + 1) for i in r["emails"])}</td><td class="n">{r["weight"]}</td></tr>')
        o.append("</tbody></table>")
    else:
        o.append(f'<p class="dim">{e(tr("nessun elemento in comune"))}</p>')
    if result["pairs"]:
        o.append(f"<h2>{e(tr('Coppie'))}</h2><table><thead><tr><th>{e(tr('email'))}</th><th class=n>{e(tr('peso'))}</th>"
                 f"<th>{e(tr('perché'))}</th></tr></thead><tbody>")
        for p in result["pairs"][:60]:
            o.append(f'<tr><td>#{p["a"]} – #{p["b"]}</td><td class="n">{p["score"]}</td>'
                     f'<td>{"<br>".join(e(x) for x in p["reasons"])}</td></tr>')
        o.append("</tbody></table>")
    o.append(f"<footer>EmailSnex v{e(__version__)}</footer></main></body></html>")
    return "".join(o)


def write_html(result: dict, out_dir: str) -> str:
    import datetime as dt
    os.makedirs(out_dir, exist_ok=True)
    p = os.path.join(out_dir, f"emailsnex-confronto-{len(result['emails'])}-email-{dt.datetime.now():%Y%m%d-%H%M%S}.html")
    with open(p, "w", encoding="utf-8") as f:
        f.write(build_html(result))
    return p
