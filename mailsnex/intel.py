# EmailSnex — servizi esterni (threat intelligence).  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Interrogazione facoltativa di database esterni per IP, domini, URL e allegati (hash).

Senza chiave (gratuiti):
    RDAP dominio   data di registrazione del dominio (dominio nuovo = sospetto), registrar
    DNSBL          liste nere via DNS: Spamhaus ZEN/DBL, SpamCop, PSBL, Barracuda, UCEPROTECT, SURBL…
    ip-api.com     posizione degli IP se manca il database DB-IP (HTTP, 45 richieste al minuto)
    urlscan.io     scansioni già fatte di un dominio (ricerca pubblica; con chiave più richieste)
    OTX AlienVault "pulse" che citano IP, domini e hash (con chiave più richieste)
Con chiave gratuita (registrazione; in Config):
    VirusTotal     IP, dominio, URL, hash degli allegati (piano gratuito: 4 richieste al minuto)
    AbuseIPDB      segnalazioni di abuso degli IP
    abuse.ch       URLhaus (URL/host malware), MalwareBazaar (hash), ThreatFox (IOC): una chiave per tutti
    Google Safe Browsing   URL di phishing / malware
    Shodan, ipinfo.io      porte aperte e dettagli degli IP

Ogni risposta diventa un dict con almeno: verdict ("malicious", "suspicious", "clean", "unknown",
"error"), summary (una riga), url (pagina del servizio da aprire nel browser). Gli indicatori
inviati ai servizi escono dal PC: per questo la ricerca parte solo con il pulsante, mai da sola
(salvo l'opzione "servizi esterni automatici" in Config).
"""
from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from .dnsq import DnsError, Resolver
from .i18n import tr
from .geo import USER_AGENT

# (impostazione, nome, pagina della chiave, pagina di registrazione, cosa controlla)
API_SERVICES = (
    ("vt_key", "VirusTotal", "https://www.virustotal.com/gui/my-apikey", "https://www.virustotal.com/gui/join-us",
     "IP · domini · URL · hash"),
    ("abuseipdb_key", "AbuseIPDB", "https://www.abuseipdb.com/account/api", "https://www.abuseipdb.com/register", "IP"),
    ("abusech_key", "abuse.ch (URLhaus · MalwareBazaar · ThreatFox)", "https://auth.abuse.ch/",
     "https://auth.abuse.ch/", "URL · domini · hash"),
    ("gsb_key", "Google Safe Browsing", "https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com",
     "https://developers.google.com/safe-browsing/v4/get-started", "URL"),
    ("urlscan_key", "urlscan.io", "https://urlscan.io/user/profile/", "https://urlscan.io/user/signup", "domini (anche senza chiave)"),
    ("otx_key", "AlienVault OTX", "https://otx.alienvault.com/settings", "https://otx.alienvault.com/", "IP · domini · hash (anche senza chiave)"),
    ("shodan_key", "Shodan", "https://account.shodan.io/", "https://account.shodan.io/register", "IP"),
    ("ipinfo_key", "ipinfo.io", "https://ipinfo.io/account/token", "https://ipinfo.io/signup", "IP"),
)

DNSBL_IP = (
    ("zen.spamhaus.org", "Spamhaus ZEN"), ("bl.spamcop.net", "SpamCop"), ("b.barracudacentral.org", "Barracuda"),
    ("psbl.surriel.com", "PSBL"), ("dnsbl.dronebl.org", "DroneBL"), ("dnsbl-1.uceprotect.net", "UCEPROTECT-1"),
    ("all.s5h.net", "s5h"),
)
DNSBL_DOMAIN = (("dbl.spamhaus.org", "Spamhaus DBL"), ("multi.surbl.org", "SURBL"), ("multi.uribl.com", "URIBL"))
SPAMHAUS_CODES = {"127.0.0.2": "SBL (spam)", "127.0.0.3": "SBL CSS", "127.0.0.4": "XBL (PC infetto / exploit)",
                  "127.0.0.9": "SBL DROP", "127.0.0.10": "PBL (IP residenziale: non dovrebbe spedire email)",
                  "127.0.0.11": "PBL", "127.0.1.2": "DBL spam", "127.0.1.4": "DBL phishing", "127.0.1.5": "DBL malware",
                  "127.0.1.6": "DBL botnet C&C", "127.0.1.102": "DBL dominio abusato (spam)",
                  "127.0.1.103": "DBL redirector abusato", "127.0.1.104": "DBL phishing (abusato)",
                  "127.0.1.105": "DBL malware (abusato)", "127.0.1.106": "DBL botnet (abusato)"}
BLOCKED_RESOLVER = {"127.255.255.252", "127.255.255.254", "127.255.255.255", "127.0.0.1"}


def _req(url: str, headers: dict | None = None, data: bytes | None = None, timeout: float = 15) -> dict:
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as e:
        # su Windows alcuni siti (es. abuse.ch) mandano una catena di certificati che il sistema non completa:
        # si riprova con i certificati di certifi, se installato (non si disattiva mai la verifica)
        ctx = _certifi_context() if "CERTIFICATE_VERIFY_FAILED" in str(e.reason) else None
        if ctx is None:
            raise
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read().decode("utf-8", errors="replace")
    return json.loads(body) if body.strip() else {}


def _certifi_context():
    try:
        import ssl

        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001
        return None


def short_error(e: Exception) -> str:
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 404:
            return tr("non presente nel database")
        if e.code in (401, 403):
            return tr("HTTP {a}: chiave API non valida o mancante", a=e.code)
        if e.code == 429:
            return tr("HTTP 429: troppe richieste (limite del piano gratuito), riprova fra un minuto")
        return f"HTTP {e.code} {e.reason}"
    if isinstance(e, urllib.error.URLError):
        return f"{tr('rete')}: {e.reason}"
    return str(e) or type(e).__name__


def _ok(**kw) -> dict:
    kw.setdefault("verdict", "unknown")
    return kw


# ====================================================================== senza chiave
def rdap_domain(domain: str, timeout: float = 15) -> dict:
    d = _req(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", {"Accept": "application/rdap+json"}, timeout=timeout)
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", []) if isinstance(e, dict)}
    created = events.get("registration")
    registrar = ""
    for ent in d.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    age_days = None
    if created:
        try:
            c = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
            age_days = (dt.datetime.now(dt.timezone.utc) - c).days
        except ValueError:
            pass
    verdict = "suspicious" if age_days is not None and age_days < 30 else "clean" if age_days is not None else "unknown"
    summary = (tr("registrato il {a} ({b} giorni fa)", a=created[:10], b=age_days) if created else tr("data di registrazione non disponibile"))
    if registrar:
        summary += f" · {registrar}"
    return _ok(verdict=verdict, created=created, expires=events.get("expiration"), updated=events.get("last changed"),
               registrar=registrar, age_days=age_days, status=d.get("status", []),
               nameservers=[n.get("ldhName") for n in d.get("nameservers", []) if isinstance(n, dict)][:6],
               summary=summary, url=f"https://lookup.icann.org/en/lookup?name={domain}")


def dnsbl_ip(ip: str, resolver: Resolver) -> dict:
    a = ipaddress.ip_address(ip)
    if a.version != 4:
        return _ok(summary=tr("DNSBL: solo IPv4"), listed=[])
    rev = ".".join(reversed(ip.split(".")))
    return _dnsbl(rev, DNSBL_IP, resolver)


def dnsbl_domain(domain: str, resolver: Resolver) -> dict:
    return _dnsbl(domain, DNSBL_DOMAIN, resolver)


def _dnsbl(name: str, zones, resolver: Resolver) -> dict:
    listed, blocked, errors = [], [], []
    for zone, label in zones:
        try:
            ans = resolver.query(f"{name}.{zone}", "A")
        except DnsError as e:
            errors.append(f"{label}: {e}")
            continue
        if not ans:
            continue
        if set(ans) & BLOCKED_RESOLVER or any(x.startswith("127.255.") for x in ans):
            blocked.append(label)
            continue
        codes = [SPAMHAUS_CODES.get(x, x) if "spamhaus" in zone else x for x in ans]
        listed.append(f"{label} ({', '.join(codes)})")
    only_pbl = listed and all("PBL" in x for x in listed)
    verdict = "suspicious" if only_pbl else "malicious" if listed else "clean"
    summary = tr("in lista: {a}", a="; ".join(listed)) if listed else tr("non presente nelle liste nere")
    if blocked:
        summary += " · " + tr("{a}: non interrogabile dal resolver pubblico (serve il DNS del provider)", a=", ".join(blocked))
    return _ok(verdict=verdict, listed=listed, blocked=blocked, errors=errors, summary=summary)


def ip_api_batch(ips: list[str], timeout: float = 15) -> dict[str, dict]:
    """Posizione di fino a 100 IP con ip-api.com (gratuito, senza chiave, solo HTTP)."""
    out: dict[str, dict] = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        data = json.dumps([{"query": ip, "fields": "status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,query,proxy,hosting"}
                           for ip in chunk]).encode()
        res = _req("http://ip-api.com/batch", {"Content-Type": "application/json"}, data, timeout)
        for r in res if isinstance(res, list) else []:
            if r.get("status") == "success":
                out[r["query"]] = r
    return out


def urlscan_search(domain: str, key: str = "", timeout: float = 15) -> dict:
    q = urllib.parse.quote(f"domain:{domain}")
    h = {"API-Key": key} if key else {}
    d = _req(f"https://urlscan.io/api/v1/search/?q={q}&size=10", h, timeout=timeout)
    res = d.get("results", []) or []
    mal = [r for r in res if (r.get("verdicts") or {}).get("overall", {}).get("malicious")]
    last = res[0].get("task", {}).get("time", "")[:10] if res else ""
    verdict = "malicious" if mal else ("unknown" if not res else "clean")
    return _ok(verdict=verdict, total=d.get("total", len(res)), malicious=len(mal), last=last,
               summary=tr("{a} scansioni", a=d.get('total', len(res))) + (tr(", {a} malevole", a=len(mal)) if mal else "") + (tr(", ultima {a}", a=last) if last else ""),
               url=f"https://urlscan.io/search/#domain%3A{domain}")


def otx(kind: str, value: str, key: str = "", timeout: float = 15) -> dict:
    sect = {"ip": "IPv6" if ":" in value else "IPv4", "domain": "domain", "hash": "file", "url": "url"}[kind]
    h = {"X-OTX-API-KEY": key} if key else {}
    d = _req(f"https://otx.alienvault.com/api/v1/indicators/{sect}/{urllib.parse.quote(value, safe='')}/general", h,
             timeout=timeout)
    pulses = (d.get("pulse_info") or {}).get("count", 0)
    names = [p.get("name", "") for p in (d.get("pulse_info") or {}).get("pulses", [])[:3]]
    # i domini molto noti (linkedin.com, google.com…) compaiono in decine di pulse solo perché citati nei
    # report: OTX li marca in "validation" (whitelist, classifiche Alexa/Majestic…) e non sono indizi
    valid = [str(v.get("source") or v.get("name") or "") for v in (d.get("validation") or []) if isinstance(v, dict)]
    if valid:
        verdict = "clean"
    else:
        verdict = "malicious" if pulses >= 5 else "suspicious" if pulses else "clean"
    return _ok(verdict=verdict, pulses=pulses, names=names, validation=valid,
               summary=(tr("indicatore noto e legittimo per OTX ({a})", a=', '.join(x for x in valid if x)[:60]) + " · " if valid else "")
               + f"{pulses} pulse" + (": " + "; ".join(names) if names else ""),
               url=f"https://otx.alienvault.com/indicator/{ {'ip': 'ip', 'domain': 'domain', 'hash': 'file', 'url': 'url'}[kind]}/{value}")


# ====================================================================== con chiave
def _vt_stats(a: dict) -> tuple[str, str]:
    st = a.get("last_analysis_stats", {}) or {}
    m, s = st.get("malicious", 0), st.get("suspicious", 0)
    tot = sum(v for v in st.values() if isinstance(v, int))
    verdict = "malicious" if m >= 2 else "suspicious" if (m or s) else "clean" if tot else "unknown"
    return verdict, tr("{a}/{b} motori la segnalano come malevola", a=m, b=tot) + (tr(", {a} sospetta", a=s) if s else "")


def virustotal(kind: str, value: str, key: str, timeout: float = 20) -> dict:
    h = {"x-apikey": key}
    if kind == "ip":
        path, page = f"ip_addresses/{value}", f"https://www.virustotal.com/gui/ip-address/{value}"
    elif kind == "domain":
        path, page = f"domains/{value}", f"https://www.virustotal.com/gui/domain/{value}"
    elif kind == "url":
        vid = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path, page = f"urls/{vid}", f"https://www.virustotal.com/gui/url/{vid}"
    else:
        path, page = f"files/{value}", f"https://www.virustotal.com/gui/file/{value}"
    try:
        d = _req(f"https://www.virustotal.com/api/v3/{path}", h, timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return _ok(verdict="unknown", summary=tr("mai visto da VirusTotal"), url=page)
        raise
    a = d.get("data", {}).get("attributes", {}) or {}
    verdict, summary = _vt_stats(a)
    extra = {}
    if kind == "file":
        extra = {"name": a.get("meaningful_name"), "type": a.get("type_description"),
                 "first_seen": a.get("first_submission_date"), "label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label")}
        if extra["label"]:
            summary += f" · {extra['label']}"
    if kind == "domain" and a.get("creation_date"):
        extra["created"] = time.strftime("%Y-%m-%d", time.gmtime(a["creation_date"]))
        summary += " · " + tr("creato {a}", a=extra['created'])
    if kind == "ip":
        extra = {"as_owner": a.get("as_owner"), "country": a.get("country")}
    return _ok(verdict=verdict, summary=summary, url=page, reputation=a.get("reputation"), **extra)


def abuseipdb(kind: str, ip: str, key: str, timeout: float = 15) -> dict:
    d = _req(f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90",
             {"Key": key}, timeout=timeout).get("data", {})
    score = d.get("abuseConfidenceScore") or 0
    # sotto il 25% sono segnalazioni sparse, normali per i grandi mittenti (LinkedIn, Google, Microsoft…)
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
    return _ok(verdict=verdict, score=score, reports=d.get("totalReports"), isp=d.get("isp"), usage=d.get("usageType"),
               tor=d.get("isTor"), country=d.get("countryCode"),
               summary=tr("fiducia di abuso {a}% · {b} segnalazioni (90 gg)", a=score, b=d.get('totalReports') or 0)
                       + (f" · {d.get('usageType')}" if d.get("usageType") else "") + (" · TOR" if d.get("isTor") else ""),
               url=f"https://www.abuseipdb.com/check/{ip}")


def abusech(kind: str, value: str, key: str, timeout: float = 15) -> dict:
    h = {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"}
    if kind == "hash":
        d = _req("https://mb-api.abuse.ch/api/v1/", h, urllib.parse.urlencode({"query": "get_info", "hash": value}).encode(), timeout)
        if d.get("query_status") == "ok" and d.get("data"):
            x = d["data"][0]
            return _ok(verdict="malicious", summary=f"MalwareBazaar: {x.get('signature') or 'malware'} · {x.get('file_type')} · visto {str(x.get('first_seen'))[:10]}",
                       signature=x.get("signature"), tags=x.get("tags"), url=f"https://bazaar.abuse.ch/sample/{value}/")
        return _ok(verdict="clean", summary=tr("MalwareBazaar: hash sconosciuto"), url=f"https://bazaar.abuse.ch/browse.php?search=sha256%3A{value}")
    if kind == "url":
        d = _req("https://urlhaus-api.abuse.ch/v1/url/", h, urllib.parse.urlencode({"url": value}).encode(), timeout)
        if d.get("query_status") == "ok":
            return _ok(verdict="malicious", summary=f"URLhaus: {d.get('threat') or 'malware'} · stato {d.get('url_status')} · {', '.join(d.get('tags') or [])}",
                       url=d.get("urlhaus_reference") or "https://urlhaus.abuse.ch/")
        return _ok(verdict="clean", summary=tr("URLhaus: URL non presente"), url="https://urlhaus.abuse.ch/browse/")
    # dominio / ip: URLhaus host + ThreatFox
    d = _req("https://urlhaus-api.abuse.ch/v1/host/", h, urllib.parse.urlencode({"host": value}).encode(), timeout)
    parts, verdict = [], "clean"
    if d.get("query_status") == "ok":
        n = d.get("url_count") or len(d.get("urls") or [])
        parts.append(tr("URLhaus: {a} URL malware", a=n))
        verdict = "malicious"
    else:
        parts.append(tr("URLhaus: non presente"))
    try:
        t = _req("https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": key, "Content-Type": "application/json"},
                 json.dumps({"query": "search_ioc", "search_term": value}).encode(), timeout)
        if t.get("query_status") == "ok" and t.get("data"):
            x = t["data"][0]
            parts.append(f"ThreatFox: {x.get('malware_printable')} ({x.get('threat_type')})")
            verdict = "malicious"
    except Exception:  # noqa: BLE001
        pass
    return _ok(verdict=verdict, summary=" · ".join(parts), url=f"https://urlhaus.abuse.ch/browse.php?search={value}")


def safe_browsing(kind: str, url: str, key: str, timeout: float = 15) -> dict:
    body = {"client": {"clientId": "mailsnex", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    d = _req(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(key)}",
             {"Content-Type": "application/json"}, json.dumps(body).encode(), timeout)
    m = d.get("matches") or []
    if m:
        types = sorted({x.get("threatType", "") for x in m})
        return _ok(verdict="malicious", summary="Safe Browsing: " + ", ".join(types),
                   url=f"https://transparencyreport.google.com/safe-browsing/search?url={urllib.parse.quote(url)}")
    return _ok(verdict="clean", summary=tr("Safe Browsing: nessuna minaccia nota"),
               url=f"https://transparencyreport.google.com/safe-browsing/search?url={urllib.parse.quote(url)}")


def shodan(kind: str, ip: str, key: str, timeout: float = 15) -> dict:
    try:
        d = _req(f"https://api.shodan.io/shodan/host/{ip}?key={urllib.parse.quote(key)}", timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return _ok(summary=tr("Shodan: nessuna informazione"), url=f"https://www.shodan.io/host/{ip}")
        raise
    vulns = len(d.get("vulns", []) or [])
    ports = sorted(d.get("ports", []))
    return _ok(verdict="suspicious" if vulns else "unknown", ports=ports, org=d.get("org"), os=d.get("os"), vulns=vulns,
               summary=tr("porte aperte {a}", a=', '.join(map(str, ports[:12]))) + (" · " + tr("{a} vulnerabilità note", a=vulns) if vulns else ""),
               url=f"https://www.shodan.io/host/{ip}")


def ipinfo_io(kind: str, ip: str, key: str, timeout: float = 15) -> dict:
    d = _req(f"https://ipinfo.io/{ip}?token={urllib.parse.quote(key)}", timeout=timeout)
    priv = d.get("privacy") or {}
    flags = [k for k in ("vpn", "proxy", "tor", "hosting", "relay") if priv.get(k)]
    return _ok(verdict="suspicious" if set(flags) & {"vpn", "proxy", "tor"} else "unknown",
               summary=" · ".join(x for x in (d.get("org"), d.get("city"), d.get("country")) if x) + (f" · {', '.join(flags)}" if flags else ""),
               url=f"https://ipinfo.io/{ip}")


# (impostazione chiave, nome, tipi, funzione, chiave obbligatoria)
SERVICES = (
    ("vt_key", "VirusTotal", ("ip", "domain", "url", "hash"), virustotal, True),
    ("abuseipdb_key", "AbuseIPDB", ("ip",), abuseipdb, True),
    ("abusech_key", "abuse.ch", ("domain", "url", "hash", "ip"), abusech, True),
    ("gsb_key", "Safe Browsing", ("url",), safe_browsing, True),
    ("urlscan_key", "urlscan.io", ("domain",), lambda k, v, key, timeout=15: urlscan_search(v, key, timeout), False),
    ("otx_key", "OTX", ("ip", "domain", "hash"), lambda k, v, key, timeout=15: otx(k, v, key, timeout), False),
    ("shodan_key", "Shodan", ("ip",), shodan, True),
    ("ipinfo_key", "ipinfo.io", ("ip",), ipinfo_io, True),
)
# limiti per non esaurire le quote gratuite (VirusTotal: 4 al minuto)
MAX_ITEMS = {"ip": 8, "domain": 10, "url": 10, "hash": 10}
VT_PAUSE = 15.5


def run(iocs: dict[str, list[str]], keys: dict[str, str], resolver: Resolver,
        emit: Callable[[str, str, str, dict], None], cancel: Callable[[], bool] | None = None,
        free: bool = True) -> dict[str, dict[str, dict]]:
    """Interroga i servizi per gli indicatori `iocs` = {"ip": [...], "domain": [...], "url": [...], "hash": [...]}.
    emit(tipo, valore, servizio, risultato) a ogni risposta. Ritorna {"tipo:valore": {servizio: risultato}}."""
    out: dict[str, dict[str, dict]] = {}
    vt_last = [0.0]

    def put(kind, value, service, res):
        out.setdefault(f"{kind}:{value}", {})[service] = res
        emit(kind, value, service, res)

    def call(kind, value, service, fn, *a):
        if cancel and cancel():
            return
        if service == "VirusTotal":
            wait = VT_PAUSE - (time.monotonic() - vt_last[0])
            if vt_last[0] and wait > 0:
                time.sleep(wait)
            vt_last[0] = time.monotonic()
        try:
            res = fn(*a)
        except Exception as e:  # noqa: BLE001
            res = {"verdict": "error", "summary": short_error(e)}
        put(kind, value, service, res)

    items = {k: list(dict.fromkeys(v))[:MAX_ITEMS.get(k, 10)] for k, v in iocs.items()}
    if free:
        from .deep import online as deep_online   # età dei domini (RDAP o WHOIS), certificati, redirect
        for d in items.get("domain", []):
            call("domain", d, "RDAP", deep_online.rdap_or_whois, d)
            call("domain", d, "DNSBL", dnsbl_domain, d, resolver)
            call("domain", d, "crt.sh", deep_online.crtsh, d)
        for ip in items.get("ip", []):
            call("ip", ip, "DNSBL", dnsbl_ip, ip, resolver)
        short = [u for u in dict.fromkeys(iocs.get("url", []) + iocs.get("extra_url", [])) if deep_online.is_shortener(u)]
        for u in short[:15]:
            call("url", u, "Redirect", deep_online.resolve_redirects, u)
    for setting, name, kinds, fn, needs_key in SERVICES:
        key = (keys.get(setting) or "").strip()
        if needs_key and not key:
            continue
        if not needs_key and not key and not free:
            continue
        for kind in kinds:
            for v in items.get(kind, []):
                call(kind, v, name, fn, kind, v, key)
    return out


def worst(results: dict[str, dict]) -> str:
    order = ("malicious", "suspicious", "clean", "unknown", "error")
    vs = [r.get("verdict", "unknown") for r in results.values()]
    for v in order:
        if v in vs:
            return v
    return "unknown"
