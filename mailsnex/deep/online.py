# EmailSnex — verifiche online dell'analisi approfondita.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Servizi senza chiave usati da "Interroga servizi" (come RDAP e DNSBL, mai da soli):

    età dei domini   RDAP, e se il registro non lo offre WHOIS (porta 43)
    crt.sh           certificati HTTPS emessi per il dominio (Certificate Transparency): il primo
                     certificato dice quando il dominio ha cominciato a essere usato davvero
    redirect         dove porta uno shortener (bit.ly, t.co…): si chiede solo il reindirizzamento al
                     servizio di accorciamento, la pagina finale non viene mai aperta

e i findings che ne derivano, calcolati in indicators.evaluate dopo ogni interrogazione.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from ..content import SHORTENERS, _host
from ..domains import lookalike as basic_lookalike
from ..domains import org_domain
from ..geo import USER_AGENT
from ..i18n import tr
from . import finding

DEEP_SERVICES = ("crt.sh", "Redirect")
NEW_DAYS = 30
EXTRA_SHORTENERS = {"tinyurl.com", "rebrand.ly", "shorturl.at", "cutt.ly", "is.gd", "v.gd", "t.ly", "bit.do", "ow.ly",
                    "buff.ly", "rb.gy", "s.id", "qr.io", "qrco.de", "l.ead.me", "linktr.ee", "lnkd.in", "t.co", "goo.su",
                    "tiny.one", "shorturl.gg", "urlz.fr", "surl.li", "u.to", "clck.ru", "tinu.be", "short.gy", "dub.sh",
                    "bitly.com", "bit.ly", "hyperurl.co", "smarturl.it", "spoo.me", "ln.run", "x.gd", "page.link", "app.link"}


def is_shortener(url: str) -> bool:
    h = _host(url)[0]
    allh = SHORTENERS | EXTRA_SHORTENERS
    return bool(h) and (h in allh or any(h.endswith("." + s) for s in allh))


# ====================================================================== età del dominio
def _parse_date(s: str) -> dt.datetime | None:
    s = (s or "").strip().split(" (")[0].strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d",
                "%d-%b-%Y", "%d.%m.%Y", "%Y.%m.%d", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%Y", "%b %d %Y", "%d %b %Y",
                "%Y%m%d", "%a %b %d %H:%M:%S %Z %Y", "%Y-%m-%d %H:%M:%S%z"):
        try:
            d = dt.datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=dt.timezone.utc)
    return None


def _whois_query(server: str, q: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((q + "\r\n").encode("idna" if not q.isascii() else "ascii"))
        buf = b""
        while len(buf) < 300_000:
            chunk = s.recv(8192)
            if not chunk:
                break
            buf += chunk
    return buf.decode("utf-8", errors="replace")


def whois_domain(domain: str, timeout: float = 12) -> dict:
    """Data di registrazione via WHOIS (server del TLD trovato su whois.iana.org)."""
    tld = domain.rsplit(".", 1)[-1]
    iana = _whois_query("whois.iana.org", tld, timeout)
    m = re.search(r"(?im)^(?:refer|whois):\s*(\S+)", iana)
    if not m:
        raise OSError(tr("nessun server WHOIS per .{a}", a=tld))
    server = m.group(1)
    txt = _whois_query(server, domain, timeout)
    ref = re.search(r"(?im)^\s*registrar whois server:\s*(\S+)", txt)
    if ref and ref.group(1).lower() != server.lower():
        try:
            txt2 = _whois_query(ref.group(1), domain, timeout)
            if len(txt2) > 200:
                txt = txt2 + "\n" + txt
        except OSError:
            pass
    cm = re.search(r"(?im)^\s*(?:creation date|created(?: on| date)?|registered(?: on| date)?|registration (?:time|date)|"
                   r"domain registration date|record created|activation date|domain_dateregistered|"
                   r"date of registration|registration date)\s*[:.]*\s*(.+?)\s*$", txt)
    rm = re.search(r"(?im)^\s*(?:registrar|sponsoring registrar|registrar name)\s*:\s*(.+?)\s*$", txt)
    em = re.search(r"(?im)^\s*(?:registry expiry date|expir\w* date|expires(?: on)?|paid-till|expire)\s*[:.]*\s*(.+?)\s*$", txt)
    created = _parse_date(cm.group(1)) if cm else None
    return {"created": created.isoformat() if created else None, "registrar": rm.group(1)[:80] if rm else "",
            "expires": em.group(1)[:40] if em else "", "server": server,
            "not_found": bool(re.search(r"(?i)(no match|not found|no data found|status:\s*available|no entries found)", txt))}


def rdap_or_whois(domain: str, timeout: float = 15) -> dict:
    """Età del dominio registrato: si interroga il dominio registrabile (lembutpasir.my.id, non sb021.lembutpasir.my.id)
    e, se il registro non lo conosce, i livelli superiori (storage.googleapis.com -> googleapis.com).
    Estensione inesistente (.rhp): nessuna query, dominio inventato."""
    from ..intel import _ok
    from .structure import tld_status
    d = (domain or "").lower().strip(".")
    if tld_status(d) is False:
        return _ok(verdict="suspicious", summary=tr("estensione .{a} inesistente: dominio inventato", a=d.rsplit(".", 1)[-1]),
                   source="PSL", url="")
    labels = (org_domain(d) or d).split(".")
    cands = [".".join(labels[i:]) for i in range(0, max(1, len(labels) - 1))]
    last, err = None, None
    for c in cands:
        try:
            r = _rdap_or_whois_one(c, timeout)
        except Exception as e:  # noqa: BLE001 - si prova il livello superiore
            err = e
            continue
        last = r
        if r.get("created") or not (r.get("not_found") or "non registrato" in r.get("summary", "") or
                                    r.get("summary") == tr("WHOIS: dominio non registrato")):
            if c != d:
                r["summary"] = f"{c}: " + r.get("summary", "")
            return r
    if last is None and err is not None:
        raise err
    return last


def _rdap_or_whois_one(domain: str, timeout: float = 15) -> dict:
    """RDAP; se il registro non lo offre o non dà la data, WHOIS. Stesso formato di intel.rdap_domain."""
    from ..intel import _ok, rdap_domain
    err = None
    try:
        r = rdap_domain(domain, timeout)
        if r.get("created"):
            r["source"] = "RDAP"
            return r
    except Exception as e:  # noqa: BLE001
        err = e
    try:
        w = whois_domain(domain, min(timeout, 12))
    except Exception as e2:  # noqa: BLE001
        if err is not None:
            raise err
        raise e2
    if w.get("not_found") and not w.get("created"):
        return _ok(verdict="suspicious", summary=tr("WHOIS: dominio non registrato"), source="WHOIS", not_found=True,
                   url=f"https://lookup.icann.org/en/lookup?name={domain}")
    created = w.get("created")
    age = None
    if created:
        age = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(created)).days
    verdict = "suspicious" if age is not None and age < NEW_DAYS else "clean" if age is not None else "unknown"
    summary = (tr("registrato il {a} ({b} giorni fa)", a=created[:10], b=age) if created else
               tr("data di registrazione non disponibile")) + f" · WHOIS {w.get('server', '')}"
    if w.get("registrar"):
        summary += f" · {w['registrar']}"
    return _ok(verdict=verdict, created=created, age_days=age, registrar=w.get("registrar", ""), expires=w.get("expires"),
               source="WHOIS", summary=summary, url=f"https://lookup.icann.org/en/lookup?name={domain}")


# ====================================================================== crt.sh
def crtsh(domain: str, timeout: float = 25) -> dict:
    d = org_domain(domain) or domain
    url = f"https://crt.sh/?q={urllib.parse.quote(d)}&output=json&deduplicate=Y"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(40_000_000).decode("utf-8", errors="replace")
    rows = json.loads(body) if body.strip() else []
    page = f"https://crt.sh/?q={urllib.parse.quote(d)}"
    if not rows:
        return {"verdict": "unknown", "summary": tr("crt.sh: nessun certificato HTTPS mai emesso per {a}", a=d), "count": 0,
                "url": page}
    nb = [_parse_date(x.get("not_before", "")) for x in rows]
    nb = [x for x in nb if x]
    first = min(nb) if nb else None
    last = max(nb) if nb else None
    now = dt.datetime.now(dt.timezone.utc)
    age = (now - first).days if first else None
    recent = sum(1 for x in nb if (now - x).days <= 30)
    issuers: dict[str, int] = {}
    for x in rows:
        m = re.search(r"O=([^,]+)", x.get("issuer_name", "") or "")
        k = (m.group(1) if m else x.get("issuer_name", "?"))[:40]
        issuers[k] = issuers.get(k, 0) + 1
    top = sorted(issuers.items(), key=lambda kv: -kv[1])[:3]
    verdict = "suspicious" if age is not None and age < NEW_DAYS else "clean"
    summary = tr("crt.sh: {a} certificati, il primo del {b} ({c} giorni fa)", a=len(rows),
                 b=first.strftime("%Y-%m-%d") if first else "?", c=age if age is not None else "?")
    if recent:
        summary += " · " + tr("{a} negli ultimi 30 giorni", a=recent)
    return {"verdict": verdict, "summary": summary, "count": len(rows), "first": first.isoformat() if first else None,
            "last": last.isoformat() if last else None, "age_days": age, "recent_30d": recent,
            "issuers": [f"{k} ({v})" for k, v in top], "url": page}


# ====================================================================== redirect degli shortener
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def resolve_redirects(url: str, timeout: float = 10, max_hops: int = 8) -> dict:
    """Segue i reindirizzamenti finché l'host è uno shortener; non apre mai la pagina finale."""
    opener = urllib.request.build_opener(_NoRedirect)
    chain = []
    cur = url
    for _ in range(max_hops):
        if not is_shortener(cur):
            break
        loc = ""
        for method in ("HEAD", "GET"):
            req = urllib.request.Request(cur, method=method, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            try:
                with opener.open(req, timeout=timeout) as r:
                    if method == "GET":
                        body = r.read(65536).decode("utf-8", errors="replace")
                        m = re.search(r"""(?i)http-equiv\s*=\s*["']?refresh["']?[^>]*url\s*=\s*([^"'>\s]+)""", body) or \
                            re.search(r"""(?i)(?:location\.(?:href|replace)\s*[=(]\s*|window\.location\s*=\s*)["']([^"']+)""", body)
                        loc = m.group(1) if m else ""
                    status = r.status
            except urllib.error.HTTPError as e:
                status = e.code
                loc = e.headers.get("Location", "") if 300 <= e.code < 400 else loc
                if e.code in (405, 403, 400) and method == "HEAD":
                    continue
            if loc or method == "GET":
                break
        chain.append({"url": cur[:500], "status": status})
        if not loc:
            break
        cur = urllib.parse.urljoin(cur, loc)
    final = cur
    fh = _host(final)[0]
    la = basic_lookalike(fh) if fh else None
    bad = []
    if la:
        bad.append(la[1])
    if fh and re.fullmatch(r"[\d.]+", fh):
        bad.append(tr("indirizzo IP"))
    if re.search(r"(?i)\.(exe|scr|zip|rar|7z|iso|img|js|vbs|hta|msi|apk|lnk|one)(\?|$)", urllib.parse.urlsplit(final).path or ""):
        bad.append(tr("scarica un file"))
    if len(chain) >= max_hops:
        bad.append(tr("troppi reindirizzamenti"))
    return {"verdict": "suspicious" if bad else "unknown", "final": final[:800], "final_host": fh, "hops": chain,
            "problems": bad, "visited_final": False,
            "summary": tr("porta a {a}", a=final[:160]) + (" · " + "; ".join(bad) if bad else ""),
            "url": ""}      # niente link cliccabile: la destinazione finale non va aperta


# ====================================================================== findings
def findings(rep) -> list[dict]:
    out = []
    intel = rep.intel or {}
    rdap_new = {k.split(":", 1)[1] for k, v in intel.items() if k.startswith("domain:") and
                (v.get("RDAP") or {}).get("verdict") == "suspicious"}
    young = []
    for key, res in intel.items():
        r = res.get("RDAP") or {}
        if key.startswith("domain:") and r.get("created") and r.get("verdict") != "suspicious":
            a = age_at_send(rep, r["created"])
            if a is not None and 0 <= a < NEW_DAYS:
                young.append((a, key.split(":", 1)[1], r["created"][:10]))
    seen_org = set()
    for a, d, c in sorted(young):
        if org_domain(d) in seen_org:
            continue
        seen_org.add(org_domain(d))
        out.append(finding(3, "Servizi esterni", tr("Dominio registrato {a} giorni prima dell'invio: {b}", a=a, b=d),
                           tr("registrato il {a}, l'email è partita il {b}: i domini di phishing si usano appena comprati",
                              a=c, b=sent_at(rep).strftime("%Y-%m-%d")), "domain:" + d))
    for key, res in intel.items():
        kind, _, val = key.partition(":")
        c = res.get("crt.sh")
        if c and c.get("verdict") == "suspicious" and val not in rdap_new:
            out.append(finding(2, "Servizi esterni", tr("Dominio usato da pochi giorni: {a}", a=val),
                               c.get("summary", ""), key))
        r = res.get("Redirect")
        if r and kind == "url":
            if r.get("problems"):
                out.append(finding(3, "Contenuto", tr("Lo shortener porta a una destinazione sospetta"),
                                   f"{val[:80]} → {r.get('final', '')[:160]} · " + "; ".join(r["problems"]), key))
            elif r.get("final") and r.get("final") != val:
                out.append(finding(0, "Contenuto", tr("Destinazione dello shortener"), f"{val[:80]} → {r.get('final', '')[:200]}", key))
    return out


def sent_at(rep):
    """Quando è partita l'email: il primo Received vero (la Date la scrive il mittente), altrimenti la Date."""
    hops = [h.date for h in rep.hops if h.date and not getattr(h, "forged", False)]
    d = min(hops) if hops else rep.date_dt
    if d is not None and d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def age_at_send(rep, created: str):
    """Giorni fra la registrazione del dominio e l'invio dell'email (None se non calcolabile)."""
    s = sent_at(rep)
    if not created or s is None:
        return None
    try:
        c = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    if c.tzinfo is None:
        c = c.replace(tzinfo=dt.timezone.utc)
    return (s - c).days


def domain_ages(rep) -> list[dict]:
    """Tabella età dei domini (RDAP / WHOIS + crt.sh) per GUI e report."""
    rows = []
    for key, res in (rep.intel or {}).items():
        if not key.startswith("domain:"):
            continue
        r, c = res.get("RDAP") or {}, res.get("crt.sh") or {}
        if not r and not c:
            continue
        rows.append({"domain": key.split(":", 1)[1], "created": (r.get("created") or "")[:10], "age_days": r.get("age_days"),
                     "age_at_send": age_at_send(rep, r.get("created") or ""),
                     "registrar": r.get("registrar", ""), "source": r.get("source", "RDAP" if r else ""),
                     "first_cert": (c.get("first") or "")[:10], "cert_age_days": c.get("age_days"), "certs": c.get("count"),
                     "rdap_verdict": r.get("verdict", ""), "crt_verdict": c.get("verdict", ""),
                     "error": "; ".join(x.get("summary", "") for x in (r, c) if x.get("verdict") == "error")})
    return rows
