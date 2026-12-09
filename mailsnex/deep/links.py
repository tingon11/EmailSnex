# EmailSnex — link in profondità.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Link "incartati" e reindirizzamenti, QR code, testo del link diverso dalla destinazione.

- Redirect leggibili senza rete: Safe Links di Microsoft, URL Defense di Proofpoint, google.com/url,
  l.facebook.com, LinkedIn, Slack, Barracuda… e qualunque parametro che contiene un altro URL
  (open redirect: un sito famoso usato come trampolino verso il sito vero).
- QR code nelle immagini (allegati, documenti, PDF, immagini incorporate): servono le librerie
  facoltative zxing-cpp (consigliata) oppure opencv o pyzbar; senza, il controllo viene saltato.
- Testo del link che cita un marchio ma porta altrove, link che scaricano file pericolosi, link a
  servizi di condivisione file.

La risoluzione online di shortener e redirect (bit.ly, t.co…) è in deep/online.py e parte solo con
"Interroga servizi": il servizio di accorciamento vede la richiesta, ma la pagina finale non viene mai aperta.
"""
from __future__ import annotations

import io
import re
import urllib.parse

from ..content import SHORTENERS, Link, _host, _link_notes
from ..domains import BRAND_OWNED, BRANDS, lookalike as basic_lookalike, org_domain
from ..i18n import tr
from . import finding

WRAPPERS = (  # (host che finisce con, percorso che inizia con, parametro) ; parametro "" = regola speciale
    ("safelinks.protection.outlook.com", "/", "url"), ("safelinks.protection.office365.us", "/", "url"),
    ("l.facebook.com", "/l.php", "u"), ("lm.facebook.com", "/l.php", "u"), ("l.instagram.com", "/", "u"),
    ("linkedin.com", "/redir/redirect", "url"), ("slack-redir.net", "/link", "url"), ("t.umblr.com", "/redirect", "z"),
    ("away.vk.com", "/away.php", "to"), ("youtube.com", "/redirect", "q"), ("linkprotect.cudasvc.com", "/url", "a"),
    ("urldefense.proofpoint.com", "/v2/url", ""), ("urldefense.com", "/v3/", ""), ("google.com", "/url", "q"),
    ("google.it", "/url", "q"), ("bing.com", "/ck/a", "u"), ("protect2.fireeye.com", "/", "u"),
    ("secure-web.cisco.com", "/", ""), ("clicktime.symantec.com", "/", "u"), ("eu.content.mimecastprotect.com", "/", ""),
)
SECURITY_WRAPPERS = ("safelinks.protection", "urldefense", "linkprotect.cudasvc", "protect2.fireeye", "secure-web.cisco",
                     "clicktime.symantec", "mimecastprotect", "trendmicro.com", "sophos.com", "barracuda")
REDIRECT_PARAMS = ("url", "u", "q", "redirect", "redirect_uri", "redirect_url", "redir", "target", "dest", "destination",
                   "goto", "go", "next", "link", "to", "out", "r", "rurl", "return", "returnurl", "continue", "z", "a")
FILE_SHARE = re.compile(r"(?i)(^|\.)(onedrive\.live\.com|1drv\.ms|drive\.google\.com|docs\.google\.com|forms\.gle|"
                        r"dropbox\.com|wetransfer\.com|we\.tl|mega\.nz|box\.com|sharepoint\.com|my\.sharepoint\.com|"
                        r"sendspace\.com|mediafire\.com|transfernow\.net|smash\.gg|filemail\.com|icloud\.com|"
                        r"notion\.site|canva\.com|padlet\.com|jotform\.com|typeform\.com|formstack\.com)$")
DOWNLOAD_EXT = re.compile(r"(?i)\.(exe|scr|msi|bat|cmd|ps1|vbs|js|jse|hta|jar|apk|iso|img|vhdx?|lnk|zip|rar|7z|"
                          r"gz|tgz|cab|one|docm|xlsm|pptm|xll|dll|reg)$")
URLISH = re.compile(r"(?i)^(https?://|www\.)|^[a-z0-9.-]+\.[a-z]{2,}(/|$)")


# ====================================================================== QR code
def qr_engine() -> str:
    for mod, name in (("zxingcpp", "zxing-cpp"), ("cv2", "opencv"), ("pyzbar.pyzbar", "pyzbar")):
        try:
            __import__(mod)
            return name
        except Exception:  # noqa: BLE001
            continue
    return ""


def decode_qr(data: bytes) -> list[str]:
    """Testo dei codici QR in un'immagine (PNG, JPEG, GIF, BMP…). Lista vuota se nessuno o se manca la libreria."""
    eng = qr_engine()
    if not eng or not data:
        return []
    try:
        from PIL import Image
        img = Image.open(io.BytesIO(data))
        img.load()
        if getattr(img, "n_frames", 1) > 1:
            img.seek(0)
        img = img.convert("L")
        w, h = img.size
        if max(w, h) > 2400:
            r = 2400 / max(w, h)
            img = img.resize((max(1, int(w * r)), max(1, int(h * r))))
        elif max(w, h) < 220:
            img = img.resize((w * 3, h * 3), Image.NEAREST)
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    try:
        if eng == "zxing-cpp":
            import zxingcpp  # type: ignore
            for r in zxingcpp.read_barcodes(img):
                if r.text and "QR" in str(r.format).upper() or (r.text and "Micro" in str(r.format)):
                    out.append(r.text)
                elif r.text and URLISH.search(r.text):
                    out.append(r.text)
        elif eng == "opencv":
            import cv2  # type: ignore
            import numpy as np  # type: ignore
            det = cv2.QRCodeDetector()
            ok, texts, _pts, _ = det.detectAndDecodeMulti(np.array(img))
            out += [t for t in (texts if ok else []) if t]
        else:
            from pyzbar.pyzbar import decode  # type: ignore
            out += [r.data.decode("utf-8", errors="replace") for r in decode(img) if r.type == "QRCODE"]
    except Exception:  # noqa: BLE001
        return []
    return list(dict.fromkeys(x.strip() for x in out if x.strip()))


# ====================================================================== redirect leggibili offline
def unwrap(url: str, depth: int = 0) -> list[dict]:
    """Catena di URL nascosti dentro `url`: [{"url", "via", "kind": wrapper|open-redirect}]."""
    if depth > 5:
        return []
    host, _scheme = _host(url)
    try:
        p = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return []
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=False)
    inner, kind = "", ""
    for suffix, path, param in WRAPPERS:
        if host == suffix or host.endswith("." + suffix) or (suffix.startswith("google.") and re.fullmatch(r"(www\.)?google\.[a-z.]+", host) and suffix == "google.com"):
            if not p.path.startswith(path):
                continue
            if param and qs.get(param):
                inner = qs[param][0]
            elif "urldefense.proofpoint.com" in host and qs.get("u"):
                inner = qs["u"][0].replace("-", "%").replace("_", "/")
                inner = urllib.parse.unquote(inner)
            elif "urldefense.com" in host:
                m = re.search(r"/v3/__(.+?)__;", url)
                inner = m.group(1) if m else ""
            kind = "wrapper" if any(w in host for w in SECURITY_WRAPPERS) else "redirect"
            break
    if not inner:
        for k in REDIRECT_PARAMS:
            for v in qs.get(k, []):
                v2 = urllib.parse.unquote(v) if "%3a" in v.lower() else v
                if re.match(r"(?i)^(https?:)?//[^/]", v2) and _host(v2)[0] and org_domain(_host(v2)[0]) != org_domain(host):
                    inner, kind = v2, "open-redirect"
                    break
            if inner:
                break
    if not inner and p.path:
        m = re.search(r"(?i)/(https?(?::|%3a)(?:/|%2f){2}[^?#]+)", p.path)
        if m:
            v = urllib.parse.unquote(m.group(1))
            if _host(v)[0] and org_domain(_host(v)[0]) != org_domain(host):
                inner, kind = v, "open-redirect"
    if not inner and p.path:
        # servizi di tracciamento che scrivono la destinazione codificata nel percorso (track.pstmrk.it/3s/sito.com%2Fpagina…)
        m = re.search(r"(?i)/((?:[a-z0-9-]+\.)+[a-z]{2,24})((?:%2f|%3f)[^/?#]*)", p.path)
        if m:
            from .structure import tld_status
            d = m.group(1).lower()
            if tld_status(d) is not False and "." in d and org_domain(d) != org_domain(host) and \
                    not re.search(r"(?i)\.(png|jpe?g|gif|svg|webp|css|js|html?|php|aspx?)$", d):
                inner, kind = "https://" + d + urllib.parse.unquote(m.group(2)), "tracker"
    if not inner:
        return []
    if inner.startswith("//"):
        inner = "https:" + inner
    return [{"url": inner, "via": host, "kind": kind}] + unwrap(inner, depth + 1)


def _notes_for(url: str, source: str = "html") -> Link:
    ln = Link(url, "", source)
    ln.host, ln.scheme = _host(url)
    _link_notes(ln)
    return ln


# ====================================================================== analisi
def analyze(rep) -> dict:
    out: dict = {"unwrapped": [], "brand_text": [], "downloads": [], "file_share": [], "extra_urls": [], "findings": []}
    for ln in rep.content.links:
        chain = unwrap(ln.url)
        if chain:
            final = chain[-1]["url"]
            fl = _notes_for(final)
            out["unwrapped"].append({"url": ln.url[:500], "chain": chain, "final": final[:500], "final_host": fl.host,
                                     "notes": [n for n in fl.notes if "http)" not in n],
                                     "lookalike": (basic_lookalike(fl.host) or ("", ""))[1] if fl.host else ""})
        if ln.text and ln.host and ln.source == "html" and not any("mostra" in n for n in ln.notes):
            b = _brand_in_text(ln.text)
            dest = _host(chain[-1]["url"])[0] if chain else ln.host
            if b and dest and not _owned_by(dest, b):
                out["brand_text"].append({"url": (chain[-1]["url"] if chain else ln.url)[:300], "text": ln.text[:120],
                                          "brand": b, "host": dest})
        path = urllib.parse.urlsplit(ln.url).path if "://" in ln.url else ""
        if DOWNLOAD_EXT.search(path or ""):
            out["downloads"].append({"url": ln.url[:300], "ext": DOWNLOAD_EXT.search(path).group(1).lower()})
        if ln.host and FILE_SHARE.search(ln.host):
            out["file_share"].append({"url": ln.url[:300], "host": ln.host})
    # URL che non sono nei link del corpo: QR code, PDF e HTML allegati, macro
    att = (rep.deep or {}).get("attachments") or {}
    extra = [(q["data"], "QR") for q in att.get("qr", []) if URLISH.search(q["data"])]
    for it in att.get("items", []):
        extra += [(u, "PDF") for u in (it.get("pdf") or {}).get("uris", [])]
        extra += [(u, "HTML") for u in (it.get("html") or {}).get("urls", [])]
        for e in (it.get("archive") or {}).get("entries", []):
            extra += [(u, "PDF") for u in (e.get("pdf") or {}).get("uris", [])]
    known = {ln.url for ln in rep.content.links}
    for url, src in dict.fromkeys(extra):
        if url in known or not url.strip():
            continue
        u = url if re.match(r"(?i)^[a-z]+:", url) else "http://" + url
        ln = _notes_for(u, src.lower())
        chain = unwrap(u)
        out["extra_urls"].append({"url": u[:500], "source": src, "host": ln.host, "notes": ln.notes,
                                  "lookalike": (basic_lookalike(ln.host) or ("", ""))[1] if ln.host else "",
                                  "final": chain[-1]["url"][:500] if chain else "",
                                  "shortener": bool(ln.host in SHORTENERS or any(ln.host.endswith("." + s) for s in SHORTENERS))})
    out["findings"] = _findings(rep, out)
    return out


def _brand_in_text(text: str) -> str:
    low = text.lower()
    for b in BRANDS:
        bn = b.split(".")[0]
        if len(bn) >= 5 and re.search(rf"\b{re.escape(bn)}\b", low):
            return org_domain(b)
    return ""


def _owned_by(host_or_url: str, brand: str, url: bool = False) -> bool:
    h = _host(host_or_url)[0] if url else host_or_url
    o = org_domain(h or "")
    bn = brand.split(".")[0]
    return bool(o) and (o == brand or o.split(".")[0] == bn or o in BRAND_OWNED or o.startswith(bn))


def _findings(rep, out: dict) -> list[dict]:
    f, cat = [], "Contenuto"
    authenticated = bool(rep.online and rep.dmarc and rep.dmarc.result == "pass")
    fd_org = org_domain(rep.from_domain or "")
    # open redirect: un sito di altri usato come trampolino
    opened = [u for u in out["unwrapped"] if any(c["kind"] in ("open-redirect", "redirect") for c in u["chain"])
              and org_domain(u["chain"][0]["via"]) != fd_org and org_domain(u["final_host"]) != fd_org]
    if opened:
        u = opened[0]
        f.append(finding(2, cat, tr("Link che passa da un altro sito per arrivare a {a} (open redirect)", a=u["final_host"] or "?"),
                         tr("{a} → {b}", a=u["chain"][0]["via"], b=u["final"][:160]) +
                         (tr(" (+{a} altri)", a=len(opened) - 1) if len(opened) > 1 else ""), "link"))
    tracked = [u for u in out["unwrapped"] if u["chain"][0]["kind"] == "tracker" and u not in opened
               and org_domain(u["final_host"] or "") not in ("", fd_org)]
    if tracked:
        u = tracked[0]
        f.append(finding(1, cat, tr("Il link passa dal tracciamento di {a} e porta a {b}", a=org_domain(u["chain"][0]["via"]), b=u["final_host"]),
                         tr("{a} → {b}", a=u["url"][:100], b=u["final"][:160]) + " · " +
                         tr("un dominio che non è quello del mittente ({a})", a=fd_org or "?"), "link"))
    wrapped_bad = [u for u in out["unwrapped"] if u["notes"] or u["lookalike"]]
    if wrapped_bad:
        u = wrapped_bad[0]
        f.append(finding(2, cat, tr("Destinazione nascosta dietro un redirect: {a}", a=u["final_host"] or "?"),
                         ("; ".join(u["notes"] + ([u["lookalike"]] if u["lookalike"] else []))[:200] + " · " + u["final"][:120]
                          + (" · " + ", ".join(x["final_host"] for x in wrapped_bad[1:4]) if len(wrapped_bad) > 1 else "")), "link"))
    if out["brand_text"] and not authenticated:
        b = out["brand_text"][0]
        f.append(finding(1, cat, tr("Il testo del link nomina {a} ma porta a {b}", a=b["brand"], b=b["host"]),
                         f"«{b['text'][:80]}» → {b['url'][:160]}", "link"))
    if out["downloads"]:
        d = out["downloads"][0]
        f.append(finding(2, cat, tr("Link che scarica un file .{a}", a=d["ext"]), d["url"][:200]
                         + (tr(" (+{a} altri)", a=len(out["downloads"]) - 1) if len(out["downloads"]) > 1 else ""), "link"))
    if out["file_share"] and not authenticated:
        s = out["file_share"][0]
        f.append(finding(1, cat, tr("Link a un servizio di condivisione file ({a})", a=s["host"]),
                         tr("i documenti condivisi sono un modo comune per portare a pagine di login false"), "link"))
    ex = out["extra_urls"]
    bad = [e for e in ex if e["shortener"] or e["lookalike"] or any("IP" in n or "punycode" in n or "'@'" in n for n in e["notes"])]
    if bad:
        e = bad[0]
        what = "; ".join([n for n in e["notes"] if "http)" not in n] + ([e["lookalike"]] if e["lookalike"] else []))
        f.append(finding(2, cat, tr("Indirizzo sospetto fuori dal corpo dell'email ({a})", a=e["source"]),
                         f"{e['url'][:160]} · {what}"[:240], "link"))
    pdf_only = [e for e in ex if e["source"] == "PDF"]
    if pdf_only and not bad:
        f.append(finding(0, cat, tr("Link dentro i PDF allegati"), tr("{a} indirizzi, es. {b}", a=len(pdf_only), b=pdf_only[0]["url"][:150]), "link"))
    return f
