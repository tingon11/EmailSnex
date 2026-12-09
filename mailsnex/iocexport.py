# EmailSnex — export degli indicatori (IOC) in STIX 2.1 e MISP.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Gli indicatori di una o più email (mittenti, IP del percorso, domini, URL, hash degli allegati e dei
file dentro gli archivi, URL dei QR code) in due formati standard:

    STIX 2.1   bundle JSON con osservabili (SCO), indicatori con pattern STIX e un report che li raccoglie
    MISP       evento JSON (formato di importazione di MISP) con attributi e oggetti "email" e "file"

Gli osservabili hanno ID deterministici (UUIDv5 come chiede STIX 2.1): esportando due volte la stessa
email si ottengono gli stessi ID, e due email con lo stesso IP condividono l'oggetto.
Gli indicatori (to_ids in MISP) si segnano solo per le email con livello di pericolo almeno 3 o per le
voci segnalate (allegati con note, link con note, servizi esterni che le danno malevole).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import uuid

from . import __version__
from .domains import BRAND_OWNED, domain_of, org_domain
from .i18n import tr

STIX_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")      # namespace degli SCO (STIX 2.1, 2.9)
MY_NS = uuid.UUID("6f1d2c1e-6a9b-4c55-9d64-2b8f2f5e5a11")
IDENTITY_ID = "identity--" + str(uuid.uuid5(MY_NS, "EmailSnex"))
COMMON = {"google.com", "gmail.com", "microsoft.com", "outlook.com", "office.com", "live.com", "apple.com", "icloud.com",
          "facebook.com", "instagram.com", "linkedin.com", "twitter.com", "x.com", "youtube.com", "w3.org", "schema.org",
          "amazonaws.com", "cloudfront.net", "akamaihd.net", "gstatic.com", "googleapis.com", "windows.net", "yahoo.com",
          "cloudflare.com", "wikipedia.org", "mozilla.org", "whatsapp.com", "tiktok.com", "pinterest.com"} | set(BRAND_OWNED)
MAIL_PROVIDERS_RE = re.compile(r"(?i)(google|microsoft|yahoo|apple|amazon|proton|outlook)")


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _canon(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sco_id(kind: str, contrib: dict) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NS, _canon(contrib))}"


# ====================================================================== raccolta
def collect(rep) -> dict:
    """Indicatori di un report, con il contesto (da dove vengono, se sono segnalati)."""
    hot = rep.level >= 3
    intel_bad = {k for k, v in (rep.intel or {}).items() if any(r.get("verdict") == "malicious" for r in v.values())}
    items: list[dict] = []

    def add(kind: str, value: str, where: str, flagged: bool = False, **extra):
        if not value:
            return
        key = f"{kind}:{value}"
        for it in items:
            if it["kind"] == kind and it["value"] == value:
                it["where"] = sorted(set(it["where"]) | {where})
                it["flagged"] = it["flagged"] or flagged
                return
        items.append({"kind": kind, "value": value, "where": [where], "flagged": flagged or key in intel_bad, **extra})

    add("email", rep.from_addr, "From", hot)
    if rep.reply_to and rep.reply_to.lower() != (rep.from_addr or "").lower():
        add("email", rep.reply_to, "Reply-To", hot)
    if rep.return_path and rep.return_path.lower() != (rep.from_addr or "").lower():
        add("email", rep.return_path, "Return-Path", False)
    for d, where in ((rep.from_domain, "From"), (domain_of(rep.reply_to), "Reply-To"), (domain_of(rep.return_path), "Return-Path")):
        if d and org_domain(d) not in COMMON:
            add("domain", d, where, hot and where != "Return-Path")
    for n in rep.nodes:
        if n.ip and n.public and n.role in ("origin", "sender"):
            big = bool(MAIL_PROVIDERS_RE.search(f"{n.org} {n.rdns}"))
            add("ip", n.ip, f"route:{n.role}", hot and not big, asn=n.asn, org=n.org, country=n.country)
    for ln in rep.content.links:
        if ln.scheme not in ("http", "https") or ln.source == "image":
            continue
        bad = bool([x for x in ln.notes if "http)" not in x]) or bool(ln.reputation)
        add("url", ln.url[:2000], "link", hot or bad)
        if ln.host and org_domain(ln.host) not in COMMON and not re.fullmatch(r"[\d.]+", ln.host):
            add("domain", ln.host, "link", (hot or bad) and org_domain(ln.host) != org_domain(rep.from_domain or "\0"))
    deep = rep.deep or {}
    for e in (deep.get("links") or {}).get("extra_urls", []):
        add("url", e["url"], e.get("source", "extra").lower(), True)
    for u in (deep.get("links") or {}).get("unwrapped", []):
        if u.get("final", "").startswith(("http://", "https://")):
            add("url", u["final"], "redirect", hot or bool(u.get("notes")))
    for key, res in (rep.intel or {}).items():
        r = res.get("Redirect")
        if r and r.get("final", "").startswith(("http://", "https://")):
            add("url", r["final"], "redirect", True)
    for a in rep.content.attachments:
        if a.size:
            add("file", a.sha256, "attachment", hot or bool(a.notes), name=a.filename, md5=a.md5, sha1=a.sha1,
                size=a.size, mime=a.content_type)
    s = rep.source
    if s.sha256 and s.kind != "paste":      # il file dell'email stesso (catena di custodia, ricerca del campione)
        add("file", s.sha256, "email-file", hot, name=s.name, md5=s.md5, sha1=s.sha1, size=s.size,
            mime="application/vnd.ms-outlook" if s.kind == "msg" else "message/rfc822" if s.kind in ("eml", "emlx") else "")
    for h in (deep.get("attachments") or {}).get("hashes", []):
        add("file", h["sha256"], "archive", True, name=h["name"], md5=h.get("md5", ""), sha1=h.get("sha1", ""),
            parent=h.get("parent", ""))
    return {"subject": rep.subject, "from": rep.from_addr, "from_name": rep.from_name, "to": rep.to, "date": rep.date,
            "date_iso": rep.date_dt.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") if rep.date_dt else None,
            "message_id": rep.message_id, "mailer": rep.mailer, "reply_to": rep.reply_to, "level": rep.level,
            "score": rep.score, "file": rep.source.name, "items": items,
            "top": [i.title for i in rep.indicators if i.points][:8]}


# ====================================================================== STIX 2.1
def _pattern_value(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def to_stix(reps: list) -> dict:
    now = _now()
    objs: dict[str, dict] = {}
    identity = {"type": "identity", "spec_version": "2.1", "id": IDENTITY_ID, "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z", "name": "EmailSnex", "identity_class": "system",
                "description": f"EmailSnex {__version__}"}
    objs[identity["id"]] = identity
    report_refs: list[str] = []

    def put(o: dict) -> str:
        objs.setdefault(o["id"], o)
        return o["id"]

    for rep in reps:
        c = collect(rep)
        refs = []
        addr_ids = {}
        for it in c["items"]:
            k, v = it["kind"], it["value"]
            if k == "email":
                o = {"type": "email-addr", "spec_version": "2.1", "id": _sco_id("email-addr", {"value": v}), "value": v}
                addr_ids[v] = put(o)
                refs.append(o["id"])
                pat = f"[email-addr:value = '{_pattern_value(v)}']"
            elif k == "ip":
                t = "ipv6-addr" if ":" in v else "ipv4-addr"
                o = {"type": t, "spec_version": "2.1", "id": _sco_id(t, {"value": v}), "value": v}
                refs.append(put(o))
                pat = f"[{t}:value = '{v}']"
            elif k == "domain":
                o = {"type": "domain-name", "spec_version": "2.1", "id": _sco_id("domain-name", {"value": v.lower()}),
                     "value": v.lower()}
                refs.append(put(o))
                pat = f"[domain-name:value = '{_pattern_value(v.lower())}']"
            elif k == "url":
                o = {"type": "url", "spec_version": "2.1", "id": _sco_id("url", {"value": v}), "value": v}
                refs.append(put(o))
                pat = f"[url:value = '{_pattern_value(v)}']"
            elif k == "file":
                hashes = {"SHA-256": v}
                if it.get("md5"):
                    hashes["MD5"] = it["md5"]
                if it.get("sha1"):
                    hashes["SHA-1"] = it["sha1"]
                contrib = {"hashes": hashes}
                if it.get("name"):
                    contrib["name"] = it["name"]
                o = {"type": "file", "spec_version": "2.1", "id": _sco_id("file", contrib), **contrib}
                if it.get("size"):
                    o["size"] = it["size"]
                if it.get("mime"):
                    o["mime_type"] = it["mime"]
                refs.append(put(o))
                pat = f"[file:hashes.'SHA-256' = '{v}']"
            else:
                continue
            if it["flagged"]:
                ind = {"type": "indicator", "spec_version": "2.1",
                       "id": "indicator--" + str(uuid.uuid5(MY_NS, pat)), "created": now, "modified": now,
                       "created_by_ref": IDENTITY_ID, "name": f"{k}: {v[:120]}",
                       "description": tr("da {a} · {b}", a=", ".join(it["where"]), b=c["subject"][:120] if c["subject"] else ""),
                       "indicator_types": ["malicious-activity" if c["level"] >= 4 else "anomalous-activity"],
                       "pattern": pat, "pattern_type": "stix", "valid_from": now,
                       "labels": ["emailsnex", f"level-{c['level']}"]}
                refs.append(put(ind))
        # il messaggio
        msg = {"type": "email-message", "spec_version": "2.1",
               "id": _sco_id("email-message", {"from_ref": addr_ids.get(c["from"], ""), "subject": c["subject"] or ""}),
               "is_multipart": bool(rep.content.attachments) or bool(rep.content.html and rep.content.text),
               "subject": c["subject"] or ""}
        if c["date_iso"]:
            msg["date"] = c["date_iso"]
        if c["from"] in addr_ids:
            msg["from_ref"] = addr_ids[c["from"]]
        to = [a for a in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", rep.to or "")][:20]
        if to:
            tids = []
            for a in to:
                o = {"type": "email-addr", "spec_version": "2.1", "id": _sco_id("email-addr", {"value": a}), "value": a}
                tids.append(put(o))
            msg["to_refs"] = tids
        if c["message_id"]:
            msg["message_id"] = c["message_id"]
        extra = {k: v for k, v in (("Reply-To", c["reply_to"]), ("X-Mailer", c["mailer"])) if v}
        if extra:
            msg["additional_header_fields"] = extra
        files = [put({"type": "file", "spec_version": "2.1", "id": _sco_id("file", {"hashes": {"SHA-256": a.sha256}, "name": a.filename}),
                      "hashes": {"SHA-256": a.sha256, "MD5": a.md5, "SHA-1": a.sha1}, "name": a.filename, "size": a.size})
                 for a in rep.content.attachments if a.size]
        if files and msg["is_multipart"]:
            msg["body_multipart"] = [{"body_raw_ref": fid, "content_disposition": "attachment"} for fid in files]
        refs.append(put(msg))
        rid = "report--" + str(uuid.uuid5(MY_NS, f"{c['message_id']}|{c['subject']}|{c['file']}"))
        put({"type": "report", "spec_version": "2.1", "id": rid, "created": now, "modified": now,
             "created_by_ref": IDENTITY_ID, "name": f"EmailSnex: {c['subject'] or c['file']}"[:250],
             "description": tr("Pericolosità {a}/5 ({b} punti). {c}", a=c["level"], b=c["score"], c="; ".join(c["top"]))[:2000],
             "report_types": ["threat-report"], "published": now, "object_refs": list(dict.fromkeys(refs)),
             "labels": ["email", f"level-{c['level']}"]})
        report_refs.append(rid)
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": list(objs.values())}


# ====================================================================== MISP
EMAIL_TEMPLATE = "a0c666e0-fc65-4be8-b48f-3423d788b552"
FILE_TEMPLATE = "688c46fb-5edb-40a3-8273-1af7923e2215"


def to_misp(reps: list, info: str = "") -> dict:
    today = dt.date.today().isoformat()
    attrs, objects = [], []
    seen = set()
    worst = max((r.level for r in reps), default=0)

    def attr(typ: str, cat: str, value: str, ids: bool, comment: str = "") -> None:
        if not value or (typ, value) in seen:
            return
        seen.add((typ, value))
        attrs.append({"type": typ, "category": cat, "value": value, "to_ids": bool(ids), "comment": comment[:250],
                      "uuid": str(uuid.uuid5(MY_NS, f"{typ}|{value}"))})

    for rep in reps:
        c = collect(rep)
        ob = {"name": "email", "meta-category": "network", "template_uuid": EMAIL_TEMPLATE, "template_version": "18",
              "description": "Email object", "uuid": str(uuid.uuid5(MY_NS, f"email|{c['message_id']}|{c['file']}")),
              "comment": tr("pericolosità {a}/5 · {b}", a=c["level"], b=c["file"]), "Attribute": []}

        def oa(rel: str, typ: str, value, ids: bool = False):
            if value:
                ob["Attribute"].append({"object_relation": rel, "type": typ, "value": str(value)[:2000], "to_ids": ids})
        oa("from", "email-src", c["from"], c["level"] >= 3)
        oa("from-display-name", "email-src-display-name", c["from_name"])
        oa("subject", "email-subject", c["subject"])
        oa("message-id", "email-message-id", c["message_id"])
        oa("reply-to", "email-reply-to", c["reply_to"], c["level"] >= 3)
        oa("x-mailer", "email-x-mailer", c["mailer"])
        oa("return-path", "email-src", rep.return_path)
        for a in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", rep.to or "")[:20]:
            oa("to", "email-dst", a)
        if c["date_iso"]:
            oa("send-date", "datetime", c["date_iso"])
        for n in rep.nodes:
            if n.ip and n.public:
                oa("received-header-ip", "ip-src", n.ip)
        objects.append(ob)
        for it in c["items"]:
            k, v, ids = it["kind"], it["value"], it["flagged"]
            com = ", ".join(it["where"])
            if k == "ip":
                attr("ip-src", "Network activity", v, ids, f"{com} · {it.get('asn', '')} {it.get('org', '')}".strip())
            elif k == "domain":
                attr("domain", "Network activity", v, ids, com)
            elif k == "url":
                attr("url", "Network activity", v, ids, com)
            elif k == "email":
                attr("email-src" if it["where"][0] != "Reply-To" else "email-reply-to", "Payload delivery", v, ids, com)
            elif k == "file":
                fo = {"name": "file", "meta-category": "file", "template_uuid": FILE_TEMPLATE, "template_version": "24",
                      "description": "File object", "uuid": str(uuid.uuid5(MY_NS, f"file|{v}")), "comment": com,
                      "Attribute": [{"object_relation": "sha256", "type": "sha256", "value": v, "to_ids": ids}]}
                for rel, typ in (("md5", "md5"), ("sha1", "sha1")):
                    if it.get(rel):
                        fo["Attribute"].append({"object_relation": rel, "type": typ, "value": it[rel], "to_ids": ids})
                if it.get("name"):
                    fo["Attribute"].append({"object_relation": "filename", "type": "filename", "value": it["name"], "to_ids": False})
                if it.get("size"):
                    fo["Attribute"].append({"object_relation": "size-in-bytes", "type": "size-in-bytes", "value": str(it["size"]),
                                            "to_ids": False, "disable_correlation": True})
                if not any(o.get("uuid") == fo["uuid"] for o in objects):
                    objects.append(fo)
    first = reps[0] if reps else None
    return {"Event": {
        "info": info or (f"EmailSnex: {first.subject or first.source.name}" if len(reps) == 1 and first else
                         tr("EmailSnex: {a} email confrontate", a=len(reps))),
        "date": today, "threat_level_id": "1" if worst >= 4 else "2" if worst >= 3 else "3" if worst >= 1 else "4",
        "analysis": "1", "distribution": "0", "published": False, "uuid": str(uuid.uuid4()),
        "Tag": [{"name": "tlp:amber"}, {"name": "emailsnex"}, {"name": 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'}],
        "Attribute": attrs, "Object": objects}}


# ====================================================================== file
def _safe(s: str, n: int = 50) -> str:
    s = re.sub(r"[^\w.-]+", "_", s or "email").strip("_")
    return s[:n] or "email"


def write(reps: list, out_dir: str, kind: str, name: str = "") -> str:
    os.makedirs(out_dir, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    base = name or (reps[0].subject or reps[0].source.name if len(reps) == 1 else f"{len(reps)}-email")
    data = to_stix(reps) if kind == "stix" else to_misp(reps)
    path = os.path.join(out_dir, f"emailsnex-{_safe(base)}-{stamp}.{kind}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    return path

