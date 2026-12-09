# EmailSnex — reti e hosting degli IP.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Che tipo di rete c'è dietro ogni IP (dal numero di ASN): grande provider di posta, servizio di invio,
cloud / VPS, hosting "bulletproof" (che tollera gli abusi), VPN, nodo Tor; e le incoerenze fra quello
che il messaggio dichiara e la rete da cui arriva davvero:

- From @gmail.com ma l'email non parte dalla rete di Google (lo stesso per Outlook, Yahoo, iCloud…);
- un server che nel Received si presenta come Google / Microsoft (HELO o reverse DNS) da una rete che
  non è la loro.

Le tabelle degli ASN sono indicative (i provider cambiano). Con il file ASN-DROP di Spamhaus
(scaricato con "Scarica / aggiorna liste" in Config) si riconoscono anche le reti segnalate come gestite
da criminali.
"""
from __future__ import annotations

import json
import os
import re

from ..domains import org_domain
from ..i18n import tr
from ..reputation import vpn_org
from . import finding

PROVIDERS = {  # provider di posta -> ASN della sua rete di invio
    "Google": {15169, 36040, 36384, 36385, 41264, 43515, 19527},
    "Microsoft": {8075, 8068, 8069, 8070, 8071, 12076, 3598, 6584},
    "Yahoo": {36646, 36647, 26101, 10310, 34010},
    "Apple": {714, 6185},
    "Proton": {62371},
    "Yandex": {13238, 208722},
    "Mail.ru": {47764, 21051},
    "Amazon SES": {16509, 14618},
    "SendGrid": {11377},
}
FREEMAIL_PROVIDER = {
    "gmail.com": "Google", "googlemail.com": "Google", "outlook.com": "Microsoft", "outlook.it": "Microsoft",
    "hotmail.com": "Microsoft", "hotmail.it": "Microsoft", "hotmail.co.uk": "Microsoft", "hotmail.fr": "Microsoft",
    "live.com": "Microsoft", "live.it": "Microsoft", "msn.com": "Microsoft", "yahoo.com": "Yahoo", "yahoo.it": "Yahoo",
    "yahoo.co.uk": "Yahoo", "yahoo.fr": "Yahoo", "ymail.com": "Yahoo", "aol.com": "Yahoo", "icloud.com": "Apple",
    "me.com": "Apple", "mac.com": "Apple", "proton.me": "Proton", "protonmail.com": "Proton", "pm.me": "Proton",
    "yandex.com": "Yandex", "yandex.ru": "Yandex", "mail.ru": "Mail.ru", "bk.ru": "Mail.ru", "inbox.ru": "Mail.ru",
    "list.ru": "Mail.ru",
}
HOST_PROVIDER = (  # nome dichiarato (HELO / reverse DNS) -> provider
    (re.compile(r"(?i)(^|\.)(google\.com|googlemail\.com|gmail\.com)$"), "Google"),
    (re.compile(r"(?i)(^|\.)(outlook\.com|hotmail\.com|office365\.com|microsoft\.com)$"), "Microsoft"),
    (re.compile(r"(?i)(^|\.)(yahoo\.com|yahoodns\.net|aol\.com)$"), "Yahoo"),
    (re.compile(r"(?i)(^|\.)(icloud\.com|apple\.com|me\.com)$"), "Apple"),
    (re.compile(r"(?i)(^|\.)(protonmail\.ch|proton\.ch|protonmail\.com)$"), "Proton"),
    (re.compile(r"(?i)(^|\.)(amazonses\.com)$"), "Amazon SES"),
    (re.compile(r"(?i)(^|\.)(sendgrid\.net)$"), "SendGrid"),
)
HOSTING = {
    14061: "DigitalOcean", 16276: "OVH", 24940: "Hetzner", 63949: "Akamai / Linode", 20473: "Vultr (Choopa)",
    51167: "Contabo", 60781: "Leaseweb", 16265: "Leaseweb", 28753: "Leaseweb", 12876: "Scaleway", 47583: "Hostinger",
    22612: "Namecheap", 26496: "GoDaddy", 398101: "GoDaddy", 8560: "IONOS", 31034: "Aruba", 31898: "Oracle Cloud",
    45102: "Alibaba Cloud", 132203: "Tencent Cloud", 136907: "Huawei Cloud", 54290: "Hostwinds", 36352: "ColoCrossing",
    8100: "QuadraNet", 40676: "Psychz", 46844: "Sharktech", 53667: "FranTech / BuyVM", 36007: "Kamatera",
    55293: "A2 Hosting", 32244: "Liquid Web", 36351: "IBM Cloud (SoftLayer)", 49505: "Selectel", 9123: "Timeweb",
    198610: "Beget", 197695: "REG.RU", 396982: "Google Cloud", 3214: "xTom", 35916: "Multacom", 25820: "IT7 Networks",
    211252: "Delis", 399629: "BL Networks", 35913: "DediPath", 19318: "Interserver", 62904: "Eonix", 30083: "GoDaddy (HEG)",
}
BULLETPROOF = {  # citati in rapporti pubblici (sanzioni, ricercatori di sicurezza) come hosting che tollera gli abusi
    44477: "Stark Industries", 200593: "Prospero", 198953: "Proton66", 210644: "Aeza Group", 202425: "IP Volume",
}
VPN_ASN = {9009: "M247", 60068: "Datacamp (CDN77)", 147049: "PacketHub", 62240: "Clouvider", 39351: "31173 Services (Mullvad)"}

_asndrop: dict[int, str] | None = None
ASNDROP_URL = "https://www.spamhaus.org/drop/asndrop.json"
ASNDROP_FILE = "asndrop.json"


def asn_number(asn) -> int | None:
    m = re.search(r"\d+", str(asn or ""))
    return int(m.group(0)) if m else None


def load_asndrop(data_dir: str | None = None) -> dict[int, str]:
    global _asndrop
    if _asndrop is not None and data_dir is None:
        return _asndrop
    res: dict[int, str] = {}
    try:
        from ..paths import find_data_dir
        d = data_dir or find_data_dir("reputation")
        p = os.path.join(d, ASNDROP_FILE)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        o = json.loads(line)
                    except ValueError:
                        continue
                    if "asn" in o:
                        res[int(o["asn"])] = str(o.get("asname") or o.get("domain") or "")
    except Exception:  # noqa: BLE001
        pass
    _asndrop = res
    return res


def download_asndrop(data_dir: str, timeout: float = 60) -> int:
    """Scarica ASN-DROP di Spamhaus in data/reputation/asndrop.json; ritorna il numero di reti."""
    import urllib.request

    from ..geo import USER_AGENT
    req = urllib.request.Request(ASNDROP_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    if b'"asn"' not in data:
        raise ValueError("file non valido")
    d = os.path.join(data_dir, "reputation")
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, ASNDROP_FILE + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, os.path.join(d, ASNDROP_FILE))
    global _asndrop
    _asndrop = None
    return len(load_asndrop(d))


def provider_of_asn(n: int | None) -> str:
    for name, s in PROVIDERS.items():
        if n in s:
            return name
    return ""


def classify(info: dict) -> dict:
    """Classe della rete di un IP (dal record ip_info dell'analizzatore)."""
    n = asn_number(info.get("asn"))
    org = info.get("org", "") or ""
    rep_ = info.get("reputation", "") or ""
    drop = load_asndrop()
    c = {"asn": n, "org": org, "class": "", "label": "", "provider": provider_of_asn(n)}
    if "tor" in rep_.lower():
        c.update({"class": "tor", "label": tr("nodo di uscita Tor")})
    elif n in drop:
        c.update({"class": "drop", "label": tr("rete in Spamhaus ASN-DROP ({a})", a=drop[n] or f"AS{n}")})
    elif n in BULLETPROOF:
        c.update({"class": "bulletproof", "label": tr("hosting bulletproof secondo rapporti pubblici ({a})", a=BULLETPROOF[n])})
    elif n in VPN_ASN or vpn_org(org):
        c.update({"class": "vpn", "label": tr("VPN o proxy commerciale ({a})", a=VPN_ASN.get(n) or org)})
    elif c["provider"]:
        c.update({"class": "mail", "label": tr("rete di {a}", a=c["provider"])})
    elif n in HOSTING or info.get("cloud"):
        c.update({"class": "hosting", "label": tr("cloud / VPS ({a})", a=HOSTING.get(n) or info.get("cloud") or org)})
    return c


def analyze(rep, analyzer=None) -> dict:
    roles: dict[str, list[str]] = {}
    for n in rep.nodes:
        if n.ip and n.public:
            roles.setdefault(n.ip, []).append(n.role)
    for n in getattr(rep, "extra_nodes", []):
        if n.ip and n.public:
            roles.setdefault(n.ip, []).append(n.role)
    ips = []
    for ip, rl in roles.items():
        info = rep.ip_info.get(ip, {})
        c = classify(info)
        c.update(ip=ip, roles=sorted(set(rl)), country=info.get("country", ""), place=info.get("place", ""))
        ips.append(c)
    out = {"ips": ips, "claims": [], "findings": [], "asndrop": len(load_asndrop())}
    out["claims"] = _claims(rep)
    out["findings"] = _findings(rep, out)
    return out


def _claims(rep) -> list[dict]:
    """Server che si presentano come un grande provider (HELO / reverse DNS) da una rete che non è sua."""
    res = []
    for h in rep.hops:
        if not h.from_ip:
            continue
        info = rep.ip_info.get(h.from_ip, {})
        if not info.get("public") or not info.get("asn"):
            continue
        n = asn_number(info.get("asn"))
        for name in (h.helo, h.from_rdns):
            nm = (name or "").strip("[]").lower().rstrip(".")
            if not nm:
                continue
            for rx, prov in HOST_PROVIDER:
                if rx.search(nm):
                    real = provider_of_asn(n)
                    if real != prov and not (prov == "Amazon SES" and n in PROVIDERS["Amazon SES"]):
                        res.append({"hop": h.index, "name": nm, "claims": prov, "ip": h.from_ip,
                                    "asn": info.get("asn"), "org": info.get("org", "")})
                    break
    return res


def _findings(rep, out: dict) -> list[dict]:
    f, cat = [], "Percorso"
    authenticated = bool(rep.online and rep.dmarc and rep.dmarc.result == "pass")
    by_ip = {x["ip"]: x for x in out["ips"]}
    origin = next((n for n in rep.nodes if n.public and n.role in ("origin", "sender")), None)
    oc = by_ip.get(origin.ip) if origin else None
    basic_origin_listed = bool(origin and origin.reputation)
    if oc:
        if oc["class"] in ("drop", "bulletproof"):
            f.append(finding(4, cat, tr("Email partita da una rete che ospita attività criminali"),
                             f"{origin.ip} · AS{oc['asn']} {oc['org']} · {oc['label']}", "node"))
        elif oc["class"] == "vpn" and not basic_origin_listed:
            f.append(finding(2, cat, tr("Email partita da una VPN o da un proxy"), f"{origin.ip} · {oc['label']}", "node"))
        elif oc["class"] == "hosting" and not authenticated:
            f.append(finding(1, cat, tr("Email partita da un server cloud / VPS"),
                             tr("{a} · {b}: i privati e le aziende di solito spediscono dal loro provider di posta",
                                a=origin.ip, b=oc["label"]), "node"))
    # From di un grande provider ma rete diversa
    prov = FREEMAIL_PROVIDER.get(org_domain(rep.from_domain or ""), "")
    if prov and origin and oc and oc.get("asn") and not authenticated:
        sender_nodes = [by_ip[n.ip] for n in rep.nodes if n.public and n.ip in by_ip and n.role in ("origin", "sender", "relay")]
        if not any(x.get("provider") == prov for x in sender_nodes):
            f.append(finding(3, "Identità", tr("Mittente @{a} ma l'email non passa dai server di {b}", a=rep.from_domain, b=prov),
                             tr("partita da {a} (AS{b} {c})", a=origin.ip, b=oc["asn"], c=oc["org"]), "from"))
    if out["claims"]:
        c = out["claims"][0]
        f.append(finding(3, cat, tr("Il server si presenta come {a} ma la rete è di {b}", a=c["claims"], b=c["org"] or c["asn"]),
                         tr("Received {a}: {b} da {c} ({d})", a=c["hop"], b=c["name"], c=c["ip"], d=c["asn"]), f"hop{c['hop']}"))
    relays_bad = [x for x in out["ips"] if x["class"] in ("tor", "drop", "bulletproof") and
                  (not origin or x["ip"] != origin.ip) and "relay" in x["roles"]]
    if relays_bad:
        x = relays_bad[0]
        f.append(finding(2, cat, tr("Il percorso passa da una rete sospetta"), f"{x['ip']} · {x['label']}", "node"))
    links_bad = [x for x in out["ips"] if x["class"] in ("drop", "bulletproof") and "link" in x["roles"]]
    if links_bad:
        x = links_bad[0]
        f.append(finding(3, "Contenuto", tr("Link ospitato su una rete che ospita attività criminali"),
                         f"{x['ip']} · {x['label']}", "link"))
    return f
