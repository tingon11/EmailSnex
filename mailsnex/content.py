# EmailSnex — contenuto: corpo, link, allegati.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Struttura MIME, testo e HTML, link (con il testo visibile), allegati con hash e tipo reale.

Niente viene aperto o eseguito: gli allegati sono solo letti per calcolarne gli hash (MD5, SHA-1,
SHA-256) e riconoscerne il tipo dai primi byte (firma del file), per scoprire estensioni false
(fattura.pdf.exe, un .pdf che in realtà è un eseguibile) e documenti Office con macro.
"""
from __future__ import annotations

import email.header
import hashlib
import html as htmlmod
import io
import re
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from .i18n import tr

URL_RE = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s<>"'`()\[\]{}]+|www\.[^\s<>"'`()\[\]{}]+\.[a-z]{2,}[^\s<>"'`()\[\]{}]*)""")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly",
              "t.ly", "rb.gy", "shorturl.at", "tiny.cc", "lnkd.in", "s.id", "v.gd", "qrco.de", "bl.ink", "short.io",
              "u.to", "clck.ru", "tr.im", "x.co", "linktr.ee", "trib.al"}
DANGEROUS_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
                 ".msi", ".msp", ".ps1", ".psm1", ".lnk", ".jar", ".cpl", ".reg", ".dll", ".iso", ".img", ".vhd",
                 ".vhdx", ".one", ".xll", ".appx", ".msix", ".chm", ".scf", ".url", ".svg", ".html", ".htm", ".shtml",
                 ".xhtml", ".mht"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".ppsm", ".potm", ".doc", ".xls", ".ppt", ".rtf"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".tgz", ".cab", ".arj", ".lzh", ".ace", ".xz", ".bz2", ".z"}
MAGIC = (
    (b"MZ", "eseguibile Windows (PE)", ".exe"), (b"\x7fELF", "eseguibile Linux (ELF)", ".elf"),
    (b"%PDF", "PDF", ".pdf"), (b"PK\x03\x04", "ZIP / Office OOXML", ".zip"), (b"Rar!", "RAR", ".rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", ".7z"), (b"\x1f\x8b", "GZIP", ".gz"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (Office 97-2003, MSI, MSG)", ".doc"),
    (b"\x89PNG", "PNG", ".png"), (b"\xff\xd8\xff", "JPEG", ".jpg"), (b"GIF8", "GIF", ".gif"), (b"{\\rtf", "RTF", ".rtf"),
    (b"MSCF", "CAB", ".cab"), (b"L\x00\x00\x00\x01\x14\x02\x00", "collegamento Windows (LNK)", ".lnk"),
    (b"CD001", "ISO", ".iso"), (b"BM", "BMP", ".bmp"), (b"RIFF", "RIFF (WAV/AVI/WEBP)", ".riff"),
    (b"<?xml", "XML", ".xml"), (b"<svg", "SVG", ".svg"), (b"\xca\xfe\xba\xbe", "Java class / Mach-O", ".class"),
)


@dataclass
class Link:
    url: str
    text: str = ""                   # testo visibile del link (HTML)
    source: str = "html"             # html, text, form, image
    host: str = ""
    scheme: str = ""
    notes: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    reputation: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    md5: str
    sha1: str
    sha256: str
    disposition: str = ""
    content_id: str = ""
    magic: str = ""                  # tipo vero dai primi byte
    notes: list[str] = field(default_factory=list)
    inner: list[str] = field(default_factory=list)   # nomi dentro gli archivi zip
    data: bytes = b""                # contenuto (per "Salva allegato"); non va negli export

    def as_dict(self) -> dict:
        d = dict(self.__dict__)
        d.pop("data", None)
        return d


@dataclass
class MimePart:
    depth: int
    content_type: str
    charset: str
    encoding: str
    size: int
    filename: str = ""
    disposition: str = ""


@dataclass
class Content:
    text: str = ""
    html: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    parts: list[MimePart] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)       # indirizzi email nel corpo
    forms: int = 0
    scripts: int = 0
    iframes: int = 0
    hidden_text: bool = False
    remote_images: int = 0
    tracking_pixels: int = 0


def decode_header_value(v) -> str:
    if v is None:
        return ""
    s = str(v)
    try:
        return str(email.header.make_header(email.header.decode_header(s)))
    except Exception:  # noqa: BLE001
        return s


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._a: list[list] = []
        self.forms = self.scripts = self.iframes = self.remote_images = self.tracking = 0
        self.hidden = False
        self.text_parts: list[str] = []
        self._skip = 0
        self.base = ""

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        style = a.get("style", "").replace(" ", "").lower()
        if any(x in style for x in ("display:none", "visibility:hidden", "font-size:0", "font-size:1px", "opacity:0")):
            self.hidden = True
        if tag == "base" and a.get("href"):
            self.base = a["href"]
        if tag == "a" and a.get("href"):
            self._a.append([a["href"], ""])
        elif tag == "form":
            self.forms += 1
            if a.get("action"):
                self.links.append(Link(a["action"], "(form action)", "form"))
        elif tag in ("script",):
            # JSON-LD e simili (azioni rapide di Gmail/Outlook nelle mail di LinkedIn, Amazon…) non sono codice
            stype = a.get("type", "").strip().lower()
            if stype in ("", "text/javascript", "application/javascript", "module", "text/ecmascript",
                         "application/ecmascript", "text/jscript", "text/vbscript"):
                self.scripts += 1
            self._skip += 1
        elif tag == "style":
            self._skip += 1
        elif tag in ("iframe", "frame", "embed", "object"):
            self.iframes += 1
            src = a.get("src") or a.get("data")
            if src:
                self.links.append(Link(src, f"({tag})", "frame"))
        elif tag == "img":
            src = a.get("src", "")
            if src.lower().startswith(("http://", "https://", "//")):
                self.remote_images += 1
                w, h = a.get("width", ""), a.get("height", "")
                if (w in ("0", "1") and h in ("0", "1")) or "width:1px" in style or "height:1px" in style:
                    self.tracking += 1
                    self.links.append(Link(src, tr("(pixel di tracciamento)"), "image"))
            if self._a:
                self._a[-1][1] += " [img] "
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh" and "url=" in a.get("content", "").lower():
            self.links.append(Link(a["content"].split("=", 1)[1].strip(" '\""), "(meta refresh)", "html"))

    def handle_endtag(self, tag):
        if tag == "a" and self._a:
            href, text = self._a.pop()
            self.links.append(Link(href, re.sub(r"\s+", " ", text).strip(), "html"))
        elif tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._skip:
            return
        if self._a:
            self._a[-1][1] += data
        self.text_parts.append(data)


def html_to_text(html: str) -> str:
    p = _LinkParser()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001
        pass
    txt = "".join(p.text_parts)
    txt = re.sub(r"[ \t\r\f\v]+", " ", txt)
    return re.sub(r"\n\s*\n+", "\n\n", txt).strip()


def _payload(part) -> bytes:
    try:
        b = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        b = None
    if b is None:
        p = part.get_payload()
        b = p.encode("utf-8", errors="replace") if isinstance(p, str) else b""
    return b


def _text(part) -> str:
    b = _payload(part)
    cs = part.get_content_charset() or "utf-8"
    try:
        return b.decode(cs, errors="replace")
    except LookupError:
        return b.decode("utf-8", errors="replace")


def magic_of(data: bytes) -> tuple[str, str]:
    for sig, name, ext in MAGIC:
        if data.startswith(sig) or (sig == b"CD001" and data[0x8001:0x8006] == b"CD001"):
            return name, ext
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<script")):
        return "HTML", ".html"
    return "", ""


def analyze_attachment(name: str, ctype: str, data: bytes, disposition: str = "", cid: str = "") -> Attachment:
    att = Attachment(name or "(senza nome)", ctype, len(data), hashlib.md5(data).hexdigest(),
                     hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest(), disposition, cid, data=data)
    low = att.filename.lower()
    exts = re.findall(r"\.[a-z0-9]{1,5}", low)
    ext = exts[-1] if exts else ""
    att.magic, real_ext = magic_of(data)
    if "‮" in att.filename:
        att.notes.append("nome con carattere di inversione RLO (estensione mascherata)")
    if len(exts) >= 2 and exts[-1] in DANGEROUS_EXT and exts[-2] in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip"):
        att.notes.append(f"doppia estensione ({''.join(exts[-2:])})")
    if ext in DANGEROUS_EXT:
        att.notes.append(f"tipo di file pericoloso ({ext})")
    if ext in MACRO_EXT:
        att.notes.append(f"documento Office che può contenere macro ({ext})")
    if real_ext == ".exe" and ext != ".exe":
        att.notes.append("in realtà è un eseguibile Windows")
    if real_ext == ".html" and ext not in (".html", ".htm", ".shtml", ".xhtml"):
        att.notes.append("in realtà è una pagina HTML")
    if real_ext == ".zip" and ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"):
        att.inner = _zip_names(data)
        if any("vbaproject.bin" in n.lower() for n in att.inner):
            att.notes.append("contiene macro VBA (vbaProject.bin)")
    elif real_ext == ".zip" or ext in ARCHIVE_EXT:
        att.inner = _zip_names(data)
        bad = [n for n in att.inner if any(n.lower().endswith(x) for x in DANGEROUS_EXT | MACRO_EXT)]
        if bad:
            att.notes.append("archivio con file pericolosi: " + ", ".join(bad[:4]))
        if _zip_encrypted(data):
            att.notes.append("archivio protetto da password (l'antivirus non lo può aprire)")
    if real_ext == ".doc" and data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        if b"V\x00B\x00A\x00" in data or b"_VBA_PROJECT" in data or b"Macros" in data:
            att.notes.append("contiene macro VBA")
    if real_ext == ".pdf":
        for tok, what in ((b"/JavaScript", "JavaScript"), (b"/OpenAction", "azione all'apertura"),
                          (b"/Launch", "avvio di programmi"), (b"/EmbeddedFile", "file incorporati"), (b"/URI", "link")):
            if tok in data:
                if what == "link":
                    continue
                att.notes.append(f"PDF con {what}")
    if ctype and real_ext and ctype.startswith("image/") and real_ext not in (".png", ".jpg", ".gif", ".bmp", ".riff", ".svg"):
        att.notes.append(f"dichiarato {ctype} ma è {att.magic}")
    return att


def _zip_names(data: bytes) -> list[str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.namelist()[:200]
    except Exception:  # noqa: BLE001
        return []


def _zip_encrypted(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return any(i.flag_bits & 0x1 for i in z.infolist())
    except Exception:  # noqa: BLE001
        return False


def _host(url: str) -> tuple[str, str]:
    u = url.strip()
    if u.lower().startswith("www."):
        u = "http://" + u
    if u.startswith("//"):
        u = "https:" + u
    try:
        p = urllib.parse.urlsplit(u)
        return (p.hostname or "").lower().rstrip("."), (p.scheme or "").lower()
    except ValueError:
        return "", ""


def _visible_host(text: str) -> str:
    m = re.search(r"(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|\b)", text or "")
    return m.group(1).lower() if m else ""


def extract(msg, headers_only: bool = False) -> Content:
    c = Content()
    if headers_only:
        return c
    texts, htmls = [], []

    def walk(part, depth: int):
        ctype = part.get_content_type()
        disp = (part.get("Content-Disposition") or "").split(";")[0].strip().lower()
        fname = decode_header_value(part.get_filename()) if part.get_filename() else ""
        if part.is_multipart():
            c.parts.append(MimePart(depth, ctype, part.get_content_charset() or "", part.get("Content-Transfer-Encoding", ""), 0))
            for sub in part.get_payload() or []:
                if hasattr(sub, "get_content_type"):
                    walk(sub, depth + 1)
            return
        data = _payload(part)
        c.parts.append(MimePart(depth, ctype, part.get_content_charset() or "", str(part.get("Content-Transfer-Encoding", "")),
                                len(data), fname, disp))
        if ctype == "message/rfc822":
            inner = part.get_payload()
            if isinstance(inner, list) and inner:
                walk(inner[0], depth + 1)
            return
        if fname or disp == "attachment" or (not ctype.startswith("text/") and ctype != "message/delivery-status"):
            if ctype.startswith("text/") and not fname and disp != "attachment":
                pass
            else:
                c.attachments.append(analyze_attachment(fname, ctype, data, disp, str(part.get("Content-ID", "")).strip("<>")))
                return
        if ctype == "text/html":
            htmls.append(_text(part))
        elif ctype.startswith("text/"):
            texts.append(_text(part))

    walk(msg, 0)
    c.text = "\n\n".join(texts).strip()
    c.html = "\n".join(htmls).strip()
    seen = set()
    if c.html:
        p = _LinkParser()
        try:
            p.feed(c.html)
        except Exception:  # noqa: BLE001
            pass
        c.forms, c.scripts, c.iframes, c.hidden_text = p.forms, p.scripts, p.iframes, p.hidden
        c.remote_images, c.tracking_pixels = p.remote_images, p.tracking
        for ln in p.links:
            ln.url = htmlmod.unescape(ln.url.strip())
            if ln.url.lower().startswith(("mailto:", "tel:", "cid:", "#", "javascript:void")) and ln.source == "html":
                if ln.url.lower().startswith("mailto:"):
                    c.emails.append(ln.url[7:].split("?")[0])
                continue
            key = (ln.url, ln.text)
            if key in seen:
                continue
            seen.add(key)
            c.links.append(ln)
        if not c.text:
            c.text = html_to_text(c.html)
    for m in URL_RE.finditer(c.text):
        url = m.group(1).rstrip(".,;:!?)>]")
        if not any(ln.url == url or (ln.text and url in ln.text) for ln in c.links):
            c.links.append(Link(url, "", "text"))
    for ln in c.links:
        ln.host, ln.scheme = _host(ln.url)
        _link_notes(ln)
    c.emails = sorted(set(c.emails) | set(EMAIL_RE.findall(c.text)))[:100]
    return c


def _link_notes(ln: Link) -> None:
    h = ln.host
    if ln.url.lower().startswith("javascript:"):
        ln.notes.append("link javascript")
    if ln.url.lower().startswith("data:"):
        ln.notes.append("link data: (contenuto incorporato)")
    if not h:
        return
    if re.fullmatch(r"[\d.]+", h) or h.startswith("["):
        ln.notes.append("indirizzo IP al posto del nome")
    if "xn--" in h:
        ln.notes.append("dominio internazionale (punycode)")
    if h in SHORTENERS or any(h.endswith("." + s) for s in SHORTENERS):
        ln.notes.append("URL accorciato (nasconde la destinazione)")
    if "@" in ln.url.split("//", 1)[-1].split("/", 1)[0]:
        ln.notes.append("'@' nell'indirizzo (il vero sito è dopo la @)")
    if ln.scheme == "http":
        ln.notes.append("non cifrato (http)")
    if ln.text:
        vis = _visible_host(ln.text)
        if vis and vis != h and not h.endswith("." + vis) and not vis.endswith("." + h):
            from .domains import org_domain
            if org_domain(vis) != org_domain(h):
                ln.notes.append(f"il testo mostra {vis} ma porta a {h}")
    if re.search(r"(?i)(login|signin|verify|account|update|secure|password|banking|wallet|unlock|confirm)", ln.url) and \
            re.search(r"(?i)\.(top|xyz|click|link|info|online|site|live|shop|icu|buzz|rest|cfd|sbs|monster|gq|tk|ml|cf|ga)$", h):
        ln.notes.append("parole da phishing su un dominio a basso costo")
    if any(h.endswith(s) for s in (".ipfs.dweb.link", "ipfs.io", ".r2.dev", "firebasestorage.googleapis.com",
                                     "storage.googleapis.com", ".blob.core.windows.net", "sharepoint.com", ".web.app",
                                     ".pages.dev", ".workers.dev", "glitch.me", "000webhostapp.com", "weebly.com",
                                     "wixsite.com", "ngrok-free.app", "ngrok.io", "trycloudflare.com")):
        ln.notes.append("ospitato su un servizio gratuito spesso usato per phishing")
