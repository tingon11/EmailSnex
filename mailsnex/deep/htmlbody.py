# EmailSnex — corpo HTML in profondità.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Moduli che chiedono credenziali, testo nascosto (con la tecnica usata), caratteri invisibili,
pixel e domini di tracciamento, script ed eventi JavaScript, redirect automatici e differenze fra la
parte di testo e la parte HTML (i filtri leggono una, tu vedi l'altra).

Il conteggio di base (form, script, testo nascosto, pixel) resta in content.py / indicators.py.
"""
from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser

from ..content import _host
from ..domains import org_domain
from ..i18n import tr
from . import finding

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
        "keygen", "command", "basefont", "frame", "isindex"}
CRED_NAME = re.compile(r"(?i)(pass|pwd|passw|login|user|email|mail|account|card|cvv|cvc|ccnum|iban|otp|pin|"
                       r"ssn|codice ?fiscale|fiscal|token|secret|security|expir|scaden)")
TRACKERS = re.compile(r"(?i)(google-analytics\.com|doubleclick\.net|list-manage\.com|mcusercontent|mailchimp|sendgrid\.net|"
                      r"hubspot|hs-analytics|mktoresp|marketo|exacttarget|salesforce|pardot|mailjet|sendinblue|brevo|"
                      r"klaviyo|mailgun|sparkpost|constantcontact|campaign-archive|getresponse|emltrk|mixpanel|"
                      r"facebook\.com/tr|bat\.bing|linkedin\.com/px|ct\.sendgrid|open\.|/open\b|/track|/pixel|beacon)")
OBFUSC = re.compile(r"(?i)(eval\s*\(|atob\s*\(|unescape\s*\(|fromcharcode|document\.write\s*\(|window\.location|"
                    r"location\.(?:href|replace)|settimeout\s*\(\s*['\"]|new\s+function\s*\(|\\x[0-9a-f]{2})")
EVENTS = re.compile(r"^on(load|error|click|mouseover|mouseenter|focus|blur|submit|change|input|keydown|keyup|"
                    r"animationstart|beforeunload|pageshow|toggle)$", re.I)
ZW = re.compile("[​‌‍⁠﻿­᠎]")


def _hidden_style(style: str) -> str:
    s = style.replace(" ", "").lower()
    if not s:
        return ""
    if "display:none" in s:
        return "display:none"
    if "visibility:hidden" in s:
        return "visibility:hidden"
    if re.search(r"font-size:0(?:px|pt|em|rem|%)?(?:;|$|!)", s) or re.search(r"font-size:[01](?:\.\d+)?px", s):
        return "font-size:0"
    if re.search(r"opacity:0(?:\.0+)?(?:;|$|!)", s):
        return "opacity:0"
    if "mso-hide:all" in s:
        return "mso-hide:all"
    if re.search(r"(max-)?height:0(?:px)?", s) and "overflow:hidden" in s:
        return "height:0"
    if re.search(r"(max-)?width:0(?:px)?", s) and "overflow:hidden" in s:
        return "width:0"
    if re.search(r"text-indent:-\d{3,}", s) or re.search(r"(left|top):-\d{3,}px", s):
        return tr("fuori dallo schermo")
    col = re.search(r"(?:^|;)color:([^;!]+)", s)
    bg = re.search(r"background(?:-color)?:([^;!]+)", s)
    if col and bg and _norm_color(col.group(1)) == _norm_color(bg.group(1)) and _norm_color(col.group(1)):
        return tr("colore uguale allo sfondo")
    if col and not bg and _norm_color(col.group(1)) in ("#ffffff",):
        return tr("testo bianco")
    return ""


def _norm_color(c: str) -> str:
    c = c.strip().lower()
    named = {"white": "#ffffff", "#fff": "#ffffff", "black": "#000000", "#000": "#000000"}
    c = named.get(c, c)
    m = re.fullmatch(r"rgba?\((\d+),(\d+),(\d+)(?:,[\d.]+)?\)", c)
    if m:
        c = "#%02x%02x%02x" % tuple(int(x) for x in m.groups())
    if re.fullmatch(r"#[0-9a-f]{3}", c):
        c = "#" + "".join(ch * 2 for ch in c[1:])
    return c if re.fullmatch(r"#[0-9a-f]{6}", c) else ""


KNOWN_TAGS = set("""a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption center
cite code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure font footer
form h1 h2 h3 h4 h5 h6 head header hr html i iframe img input ins kbd label legend li link main map mark meta meter nav
noscript object ol optgroup option output p param picture pre progress q rp rt ruby s samp script section select small
source span strike strong style sub summary sup svg table tbody td template textarea tfoot th thead time title tr track tt
u ul var video wbr marquee blink nobr big basefont frame frameset noframes applet acronym dir center xml path g rect
circle line polyline polygon text tspan defs use image lineargradient stop clippath mask pattern symbol title desc
o:p v:shape v:roundrect v:rect v:fill v:textbox v:imagedata w:wrap xml""".split())
INVENTED = re.compile(r"^(?=[a-z0-9]*\d)[a-z0-9]{6,}$|^\d")


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, str]] = []          # (tag, tecnica di nascondimento o "")
        self.forms: list[dict] = []
        self._form: dict | None = None
        self.hidden_chars = 0
        self.hidden_samples: list[str] = []
        self.techniques: dict[str, int] = {}
        self.visible: list[str] = []
        self.events: dict[str, int] = {}
        self.script_src: list[str] = []
        self.script_text: list[str] = []
        self._in_script = False
        self._in_style = False
        self.css: list[str] = []
        self.meta_refresh = ""
        self.base_href = ""
        self.pixels: list[str] = []
        self.remote_imgs: list[str] = []
        self.bg_images: list[str] = []
        self.js_links = 0
        self.hidden_links = 0
        self.comment_chars = 0
        self.comment_samples: list[str] = []
        self.invented_tags = 0
        self.alt_dest: list[tuple[str, str, str]] = []     # (href, attributo, altro URL) nello stesso <a>
        self.webmail: dict[str, int] = {}                  # tracce di HTML copiato da una webmail
        self.img_refs: list[str] = []                      # URL originali delle immagini e testi alt

    def handle_comment(self, data):
        txt = " ".join((data or "").split())
        # i commenti condizionali di Outlook ([if mso]…) e quelli brevi sono normali
        if not txt or txt.lower().startswith(("[if", "<![endif", "[endif")) or len(txt) < 40:
            return
        self.comment_chars += len(txt)
        if len(self.comment_samples) < 2:
            self.comment_samples.append(txt[:200])

    def _hidden(self) -> str:
        for _t, h in self.stack:
            if h and h != "mso-hide:all":        # nascosto solo in Outlook (versioni alternative dei pulsanti): normale
                return h
        return ""

    def handle_starttag(self, tag, attrs):
        if tag not in KNOWN_TAGS and "-" not in tag and ":" not in tag and INVENTED.search(tag):
            self.invented_tags += 1
        a = {k.lower(): (v or "") for k, v in attrs}
        tech = _hidden_style(a.get("style", ""))
        if "hidden" in a and tag not in ("input",):
            tech = tech or "hidden"
        for k in a:
            if EVENTS.match(k):
                self.events[k] = self.events.get(k, 0) + 1
        m = re.search(r"url\(\s*['\"]?(https?://[^'\")\s]+)", a.get("style", ""), re.I)
        if m:
            self.bg_images.append(m.group(1))
        if a.get("background", "").lower().startswith(("http://", "https://")):
            self.bg_images.append(a["background"])
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": [],
                          "credential": False}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select"):
            t = (a.get("type") or ("text" if tag == "input" else tag)).lower()
            name = a.get("name") or a.get("id") or a.get("placeholder") or ""
            if self._form is None:
                self._form = {"action": "", "method": "", "inputs": [], "credential": False, "orphan": True}
                self.forms.append(self._form)
            if t not in ("hidden", "submit", "button", "image", "reset"):
                self._form["inputs"].append({"type": t, "name": name[:40]})
                if t == "password" or (t in ("text", "email", "tel", "number") and CRED_NAME.search(name)):
                    self._form["credential"] = True
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.script_src.append(a["src"])
        elif tag == "style":
            self._in_style = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            self.meta_refresh = m.group(1).strip() if m else a.get("content", "")
        elif tag == "base" and a.get("href"):
            self.base_href = a["href"]
        elif tag == "img":
            src = a.get("src", "")
            self.img_refs.append(a.get("alt", "") + " " + " ".join(_proxied_originals(src)) + " " + src)
            if re.search(r"(?i)^https?://ci\d\.googleusercontent\.com/(meips|proxy)/", src):
                self.webmail["Gmail"] = self.webmail.get("Gmail", 0) + 1
            if re.search(r"(?i)^https?://[\w.-]*yusercontent\.com/mail\?", src) or "yusercontent.com%2Fmail" in src:
                self.webmail["Yahoo"] = self.webmail.get("Yahoo", 0) + 1
            if src.lower().startswith(("http://", "https://", "//")):
                self.remote_imgs.append(src)
                st = a.get("style", "").replace(" ", "").lower()
                w, h = a.get("width", "").strip("px"), a.get("height", "").strip("px")
                if (w in ("0", "1") and h in ("0", "1")) or ("width:1px" in st and "height:1px" in st) or \
                        "display:none" in st or (w in ("0", "1") and not h) or (h in ("0", "1") and not w):
                    self.pixels.append(src)
        elif tag == "a":
            href = a.get("href", "")
            if a.get("data-saferedirecturl"):
                self.webmail["data-saferedirecturl"] = self.webmail.get("data-saferedirecturl", 0) + 1
            for attr in ("data-saferedirecturl", "title", "originalsrc", "data-original-href", "data-href"):
                v = a.get(attr, "").strip()
                if href and re.match(r"(?i)^https?://\S+$", v) and v != href:
                    self.alt_dest.append((href, attr, v))
            if href.lower().startswith("javascript:") and not href.lower().startswith("javascript:void"):
                self.js_links += 1
            if self._hidden() or (tech and tech != "mso-hide:all"):
                self.hidden_links += 1
        if tag not in VOID:
            self.stack.append((tag, tech))
        if tech:
            self.techniques[tech] = self.techniques.get(tech, 0) + 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID and self.stack and self.stack[-1][0] == tag:
            self.stack.pop()

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self._in_script:
            self.script_text.append(data)
            return
        if self._in_style:
            self.css.append(data)
            return
        txt = data.strip()
        if not txt:
            return
        if self._hidden():
            self.hidden_chars += len(txt)
            if sum(len(x) for x in self.hidden_samples) < 600:
                self.hidden_samples.append(txt[:200])
        else:
            self.visible.append(data)


def _proxied_originals(src: str) -> list[str]:
    """URL vero delle immagini passate dal proxy di Gmail (…=s0-d-e1-ft#https://…) o di Yahoo (?url=…)."""
    out, cur = [], src or ""
    for _ in range(4):
        m = re.search(r"#(https?://.+)$", cur)
        if m and "googleusercontent.com" in cur.split("#", 1)[0]:
            cur = m.group(1)
            out.append(cur)
            continue
        m = re.search(r"(?i)yusercontent\.com/mail\?(?:.*&)?url=([^&]+)", cur)
        if m:
            cur = urllib.parse.unquote(m.group(1))
            out.append(cur)
            continue
        break
    return out


FORWARD = re.compile(r"(?i)^\s*(fwd?|fw|i|inoltro|wg|tr|rv|enc|doorst|pd)\s*:|forwarded message|messaggio inoltrato|"
                     r"original message|messaggio originale|weitergeleitete nachricht|message transféré|mensaje reenviado")


def analyze(rep) -> dict:
    c = rep.content
    html = c.html or ""
    out: dict = {"has_html": bool(html), "findings": []}
    if not html:
        return out
    p = _Parser()
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001
        pass
    css = "\n".join(p.css)
    for m in re.finditer(r"url\(\s*['\"]?(https?://[^'\")\s]+)", css, re.I):
        p.bg_images.append(m.group(1))
    visible = " ".join(p.visible)
    forms = []
    for fm in p.forms:
        act = fm.get("action", "")
        host = _host(act)[0] if act else ""
        forms.append({**fm, "action_host": host, "external": bool(host) and org_domain(host) != org_domain(rep.from_domain or ""),
                      "insecure": act.lower().startswith("http:"), "data_uri": act.lower().startswith("data:")})
    script_text = "\n".join(p.script_text)
    obf = sorted({m.group(1).lower() for m in OBFUSC.finditer(script_text)})
    trackers = sorted({org_domain(_host(u)[0]) for u in p.pixels + p.remote_imgs + p.bg_images
                       if TRACKERS.search(u) and _host(u)[0]})
    out.update({
        "forms": forms,
        "hidden": {"chars": p.hidden_chars, "techniques": p.techniques, "samples": p.hidden_samples[:4],
                   "preheader": bool(p.hidden_chars and p.hidden_chars <= 300), "hidden_links": p.hidden_links},
        "zero_width": len(ZW.findall(visible)),
        "tracking": {"pixels": len(p.pixels), "pixel_hosts": sorted({_host(u)[0] for u in p.pixels if _host(u)[0]})[:10],
                     "remote_images": len(p.remote_imgs), "css_images": len(p.bg_images), "tracker_domains": trackers[:12]},
        "scripts": {"inline": sum(1 for s in p.script_text if s.strip()), "external": p.script_src[:10],
                    "events": p.events, "js_links": p.js_links, "obfuscation": obf},
        "meta_refresh": p.meta_refresh[:300], "base_href": p.base_href[:300],
        "comments": {"chars": p.comment_chars, "samples": p.comment_samples},
        "invented_tags": p.invented_tags,
        "webmail_copy": p.webmail,
        "alt_destinations": _alt_destinations(p.alt_dest),
        "brand_images": _brand_images(rep, p.img_refs),
    })
    out["text_vs_html"] = _compare_parts(rep, visible)
    out["findings"] = _findings(rep, out)
    return out


def _alt_destinations(rows: list[tuple[str, str, str]]) -> list[dict]:
    """Link con un secondo URL (title, data-saferedirecturl…) che porta a un sito diverso da quello del link."""
    from .links import unwrap

    def final_org(u: str) -> str:
        ch = unwrap(u)
        return org_domain(_host(ch[-1]["url"] if ch else u)[0])
    out, seen = [], set()
    for href, attr, v in rows:
        a, b = final_org(href), final_org(v)
        if a and b and a != b and (href, v) not in seen:
            seen.add((href, v))
            out.append({"href": href[:300], "href_final": a, "attr": attr, "other": v[:300], "other_final": b})
    return out[:10]


def _brand_images(rep, refs: list[str]) -> list[str]:
    """Marchi nelle immagini (nome del file, sito da cui arriva il logo, testo alt) che non sono del mittente."""
    from ..domains import brand_names_in, brand_owns
    fd = rep.from_domain or ""
    found: list[str] = []
    for r in refs:
        for b in brand_names_in(re.sub(r"[_\-/.=?&#%]+", " ", r)):
            if b not in found and not brand_owns(b, fd):
                found.append(b)
    return found[:6]


def _words(s: str) -> set[str]:
    return {w for w in re.findall(r"[^\W\d_]{4,}", (s or "").lower())}


def _compare_parts(rep, visible_html: str) -> dict:
    c = rep.content
    has_plain = any(p.content_type == "text/plain" and not p.filename and p.disposition != "attachment" for p in c.parts)
    res = {"has_text_part": has_plain, "similarity": None, "only_in_text_hosts": [], "only_in_html_hosts": []}
    if not has_plain or not c.text.strip():
        return res
    a, b = _words(c.text), _words(visible_html)
    res["text_words"], res["html_words"] = len(a), len(b)
    if a and b:
        res["similarity"] = round(len(a & b) / len(a | b), 3)
    from .links import unwrap

    def final_org(u: str) -> str:
        ch = unwrap(u)
        return org_domain(_host(ch[-1]["url"] if ch else u)[0])
    th = {final_org(u) for u in re.findall(r"https?://[^\s<>\"']+", c.text) if _host(u)[0]}
    hh = {final_org(ln.url) for ln in c.links if ln.source == "html" and ln.host}
    th.discard("")
    hh.discard("")
    res["only_in_text_hosts"] = sorted(th - hh)[:8]
    res["only_in_html_hosts"] = sorted(hh - th)[:8] if th else []
    return res


def _findings(rep, out: dict) -> list[dict]:
    f, cat = [], "Contenuto"
    com = out.get("comments") or {}
    if com.get("chars", 0) >= 500:
        f.append(finding(2, cat, tr("Molto testo dentro commenti HTML ({a} caratteri)", a=com["chars"]),
                         tr("testo invisibile di riempimento: serve a confondere i filtri antispam che imparano dalle parole") +
                         (f" · «{com['samples'][0][:120]}»" if com.get("samples") else ""), "html"))
    if out.get("invented_tags", 0) >= 20:
        f.append(finding(2, cat, tr("Tag HTML inventati ({a})", a=out["invented_tags"]),
                         tr("codice casuale che cambia l'impronta dell'email a ogni invio, per sfuggire ai filtri (hash busting)"),
                         "html"))
    authenticated = bool(rep.online and rep.dmarc and rep.dmarc.result == "pass")
    # HTML copiato da un'email vera aperta in una webmail (immagini dal proxy di Gmail/Yahoo, data-saferedirecturl)
    wm = out.get("webmail_copy") or {}
    if wm:
        fwd = bool(FORWARD.search(rep.subject or "") or FORWARD.search(rep.content.text or "") or
                   FORWARD.search(rep.content.html or "") or "gmail_quote" in (rep.content.html or ""))
        f.append(finding(0 if fwd else 2, cat, tr("HTML copiato da un'email aperta in una webmail"),
                         ", ".join(f"{k}×{v}" for k, v in wm.items()) + " · " +
                         (tr("è un inoltro: normale") if fwd else
                          tr("immagini passate dal proxy della webmail e link riscritti da Gmail: chi l'ha spedita ha copiato "
                             "il codice di un'email vera, di solito quella del marchio che imita")), "html"))
    alt = out.get("alt_destinations") or []
    if alt:
        x = alt[0]
        f.append(finding(2, "Contenuto", tr("Lo stesso link nasconde altre destinazioni"),
                         tr("il link porta a {a}, ma il suo attributo {b} punta a {c}", a=x["href_final"], b=x["attr"], c=x["other_final"]) +
                         (tr(" (+{a} altri)", a=len(alt) - 1) if len(alt) > 1 else "") + " · " +
                         tr("resti di altre campagne: il codice è stato riciclato"), "link"))
    bi = out.get("brand_images") or []
    from ..domains import brand_as_written, brand_names_in
    claimed = set(brand_names_in(rep.from_name or "") + brand_names_in(rep.subject or ""))
    shown = [b for b in bi if b in claimed]
    if shown:
        f.append(finding(2, "Identità", tr("Si presenta come {a} anche con i loghi, ma il mittente è {b}",
                                               a=brand_as_written(shown[0], rep.from_name or "", rep.subject or ""), b=rep.from_domain or "?"),
                         tr("immagini di {a} nel corpo e nome {a} nel mittente o nell'oggetto: il dominio non appartiene al marchio",
                            a=", ".join(brand_as_written(b, rep.from_name or "", rep.subject or "") for b in shown)), "from"))
    cred = [fm for fm in out["forms"] if fm["credential"]]
    if cred:
        fm = cred[0]
        kinds = ", ".join(sorted({i["type"] for i in fm["inputs"]}))
        extra = []
        if fm["external"]:
            extra.append(tr("invia a {a}", a=fm["action_host"]))
        if fm["insecure"]:
            extra.append(tr("senza cifratura (http)"))
        if fm["data_uri"]:
            extra.append("data:")
        f.append(finding(3, cat, tr("Modulo nell'email che chiede credenziali o dati di pagamento"),
                         (kinds + (" · " + ", ".join(extra) if extra else ""))[:200], "form"))
    h = out["hidden"]
    if h["chars"] > 500 and not authenticated:
        f.append(finding(2, cat, tr("Molto testo nascosto ({a} caratteri)", a=h["chars"]),
                         tr("tecniche: {a} · serve a confondere i filtri antispam", a=", ".join(h["techniques"]) or "?"), "hidden"))
    if h.get("hidden_links", 0) >= 3 and not authenticated:
        f.append(finding(1, cat, tr("Link nascosti nell'HTML"), tr("{a} link invisibili", a=h["hidden_links"]), "hidden"))
    if out["zero_width"] >= 5:
        f.append(finding(2, cat, tr("Caratteri invisibili dentro il testo ({a})", a=out["zero_width"]),
                         tr("spezzano le parole per non farle riconoscere ai filtri"), "hidden"))
    s = out["scripts"]
    if s["obfuscation"]:
        f.append(finding(2, cat, tr("JavaScript offuscato o che reindirizza"), ", ".join(s["obfuscation"][:6]), "script"))
    ev = sum(s["events"].values()) + s["js_links"]
    if ev:
        f.append(finding(1, cat, tr("Eventi JavaScript negli elementi HTML"),
                         ", ".join(f"{k}×{v}" for k, v in s["events"].items()) + (f" javascript:×{s['js_links']}" if s["js_links"] else ""), "script"))
    if s["external"]:
        f.append(finding(1, cat, tr("Script caricati da un sito esterno"), ", ".join(s["external"][:3])[:200], "script"))
    if out["meta_refresh"]:
        f.append(finding(2, cat, tr("Reindirizzamento automatico (meta refresh)"), out["meta_refresh"][:200], "link"))
    if out["base_href"] and _host(out["base_href"])[0] and org_domain(_host(out["base_href"])[0]) != org_domain(rep.from_domain or ""):
        f.append(finding(1, cat, tr("Tag <base> verso un altro sito"), tr("tutti i link relativi portano a {a}", a=out["base_href"][:150]), "link"))
    tv = out["text_vs_html"]
    sim = tv.get("similarity")
    if sim is not None and sim < 0.15 and tv.get("text_words", 0) >= 40 and tv.get("html_words", 0) >= 40:
        f.append(finding(0 if authenticated else 2, cat, tr("La parte di testo e la parte HTML dicono cose diverse"),
                         tr("somiglianza {a}% · i filtri possono leggere una versione e tu vederne un'altra", a=round(sim * 100)), "body"))
    if tv.get("only_in_html_hosts") and tv.get("only_in_text_hosts") and not authenticated:
        f.append(finding(1, cat, tr("I link della parte di testo e della parte HTML portano a siti diversi"),
                         tr("solo HTML: {a} · solo testo: {b}", a=", ".join(tv["only_in_html_hosts"][:3]),
                            b=", ".join(tv["only_in_text_hosts"][:3])), "body"))
    t = out["tracking"]
    if t["tracker_domains"]:
        f.append(finding(0, cat, tr("Servizi di tracciamento nelle immagini"), ", ".join(t["tracker_domains"][:6]), "tracking"))
    return f
