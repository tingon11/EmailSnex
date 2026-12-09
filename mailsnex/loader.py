# EmailSnex — lettura dei file email.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Da un file (o da un testo incollato) ai byte RFC 5322 del messaggio da analizzare.

Formati:
    .eml  .txt  .msg (Outlook)  .emlx (Apple Mail)  .mbox / .mbx (più messaggi)  header incollati
    .eml dentro un .zip (il primo messaggio trovato)

Il file originale non viene mai modificato. Per i .msg di Outlook il messaggio viene ricostruito
dagli header di trasporto e dal corpo: header e percorso sono quelli veri, ma la firma DKIM in genere
non si può più verificare (il corpo non è più identico byte per byte) e lo si segnala.
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import io
import mailbox
import os
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from email.message import EmailMessage

EXTENSIONS = (".eml", ".msg", ".emlx", ".mbox", ".mbx", ".txt", ".zip")
FILETYPES = [("Email", "*.eml *.msg *.emlx *.mbox *.mbx *.txt *.zip"), ("EML", "*.eml"), ("Outlook MSG", "*.msg"),
             ("Apple Mail EMLX", "*.emlx"), ("MBOX", "*.mbox *.mbx"), ("Testo (header)", "*.txt"), ("Tutti i file", "*.*")]
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
HEADER_LINE = re.compile(rb"^[!-9;-~]+:[ \t]?", re.M)


class LoadError(Exception):
    pass


@dataclass
class Source:
    name: str                       # nome del file (o "testo incollato")
    path: str = ""
    kind: str = "eml"               # eml, msg, emlx, mbox, paste, zip
    raw: bytes = b""                # il messaggio, così com'è
    size: int = 0                   # dimensione del file originale
    notes: list[str] = field(default_factory=list)
    index: int = 0                  # per gli mbox: quale messaggio
    count: int = 1                  # per gli mbox: quanti messaggi
    headers_only: bool = False      # solo header (incollati): niente corpo da analizzare
    md5: str = ""                   # hash del file originale, così com'è sul disco (catena di custodia)
    sha1: str = ""
    sha256: str = ""
    msg_sha256: str = ""            # SHA-256 del messaggio analizzato, se diverso dal file (mbox, zip, .msg…)

    def hash_rows(self) -> list[tuple[str, str]]:
        """(etichetta, valore) per GUI e report; vuota se gli hash non sono stati calcolati."""
        rows = [(k, v) for k, v in (("MD5", self.md5), ("SHA-1", self.sha1), ("SHA-256", self.sha256)) if v]
        if self.msg_sha256 and self.msg_sha256 != self.sha256:
            rows.append(("SHA-256 messaggio", self.msg_sha256))
        return rows


@dataclass
class MboxEntry:
    index: int
    subject: str
    sender: str
    date: str


def _hash_bytes(src: Source, data: bytes) -> None:
    src.md5, src.sha1, src.sha256 = (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
                                     hashlib.sha256(data).hexdigest())


def _hash_file(src: Source, path: str) -> None:
    """Hash del file originale, letto a blocchi: il file non viene modificato."""
    hs = (hashlib.md5(), hashlib.sha1(), hashlib.sha256())
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            for h in hs:
                h.update(block)
    src.md5, src.sha1, src.sha256 = (h.hexdigest() for h in hs)


def _clean(raw: bytes) -> bytes:
    """Toglie BOM e la riga "From " degli mbox; normalizza i fine riga a CRLF solo se servono."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if raw.startswith(b"From ") and b"\n" in raw[:1000]:     # "From " (spazio) = separatore mbox, non "From:"
        raw = raw.split(b"\n", 1)[1]
    return raw.lstrip(b"\r\n")


def looks_like_email(raw: bytes) -> bool:
    head = raw[:8192]
    return len(HEADER_LINE.findall(head)) >= 2


def from_text(text: str) -> Source:
    """Header (ed eventualmente corpo) incollati: Gmail "Mostra originale", Outlook "Proprietà", ecc."""
    t = text.replace("\r\n", "\n").strip("\n")
    lines = t.split("\n")
    # righe incollate con rientri persi: una riga che non è "Nome: valore" continua la precedente
    raw = "\n".join(lines)
    headers_only = "\n\n" not in raw
    if headers_only:
        raw += "\n\n"
    src = Source("testo incollato", kind="paste", raw=raw.encode("utf-8", errors="replace"), size=len(raw),
                 headers_only=headers_only)
    _hash_bytes(src, src.raw)
    if not looks_like_email(src.raw):
        raise LoadError("Il testo non sembra contenere header email (righe 'Nome: valore').")
    if headers_only:
        src.notes.append("solo header: corpo, link e allegati non disponibili")
    return src


def mbox_entries(path: str) -> list[MboxEntry]:
    out = []
    box = mailbox.mbox(path, create=False)
    try:
        for i, msg in enumerate(box):
            out.append(MboxEntry(i, _hdr(msg.get("Subject")), _hdr(msg.get("From")), _hdr(msg.get("Date"))))
    finally:
        box.close()
    return out


def _hdr(v) -> str:
    if v is None:
        return ""
    try:
        return str(email.header.make_header(email.header.decode_header(str(v))))
    except Exception:  # noqa: BLE001
        return str(v)


def load(path: str, index: int = 0) -> Source:
    """Legge il file e ritorna il messaggio. Per gli mbox `index` sceglie quale (0 = il primo)."""
    if not os.path.isfile(path):
        raise LoadError(f"File non trovato: {path}")
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(16)
    ext = os.path.splitext(path)[1].lower()
    name = os.path.basename(path)
    if head.startswith(OLE_MAGIC) or ext == ".msg":
        src = _load_msg(path)
    elif head.startswith(b"PK") or ext == ".zip":
        src = _load_zip(path)
    elif ext in (".mbox", ".mbx") or (head.startswith(b"From ") and _many_from(path)):
        src = _load_mbox(path, index)
    elif ext == ".emlx":
        src = _load_emlx(path)
    else:
        with open(path, "rb") as f:
            raw = _clean(f.read())
        if not looks_like_email(raw):
            raise LoadError("Il file non sembra un messaggio email (mancano gli header).")
        src = Source(name, kind="eml", raw=raw)
        if b"\n\n" not in raw.replace(b"\r\n", b"\n"):
            src.headers_only = True
            src.raw = raw.rstrip(b"\r\n") + b"\n\n"
            src.notes.append("solo header: corpo, link e allegati non disponibili")
    src.name, src.path, src.size = name, os.path.abspath(path), size
    try:
        _hash_file(src, path)
        src.msg_sha256 = hashlib.sha256(src.raw).hexdigest()
    except OSError:
        pass
    return src


def _many_from(path: str) -> bool:
    with open(path, "rb") as f:
        data = f.read(1 << 20)
    return len(re.findall(rb"(?m)^From \S+ ", data)) > 1


def _load_mbox(path: str, index: int) -> Source:
    box = mailbox.mbox(path, create=False)
    try:
        keys = list(box.keys())
        if not keys:
            raise LoadError("Nessun messaggio nel file mbox.")
        index = max(0, min(index, len(keys) - 1))
        raw = box.get_bytes(keys[index])
    finally:
        box.close()
    src = Source(os.path.basename(path), kind="mbox", raw=_clean(raw), index=index, count=len(keys))
    if len(keys) > 1:
        src.notes.append(f"mbox: messaggio {index + 1} di {len(keys)}")
    return src


def _load_emlx(path: str) -> Source:
    with open(path, "rb") as f:
        data = f.read()
    first, _sep, rest = data.partition(b"\n")
    try:
        n = int(first.strip())
        raw = rest[:n]
    except ValueError:
        raw = data
    return Source(os.path.basename(path), kind="emlx", raw=_clean(raw))


def _load_zip(path: str) -> Source:
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise LoadError(f"Archivio zip non valido: {e}") from e
    with z:
        names = [n for n in z.namelist() if n.lower().endswith((".eml", ".msg", ".emlx", ".txt"))]
        if not names:
            raise LoadError("Nello zip non c'è nessun file .eml / .msg.")
        inner = names[0]
        data = z.read(inner)
    if data.startswith(OLE_MAGIC):
        with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as t:
            t.write(data)
        try:
            src = _load_msg(t.name)
        finally:
            os.unlink(t.name)
    else:
        src = Source(inner, kind="eml", raw=_clean(data))
    src.kind = "zip"
    src.notes.append(f"dallo zip: {inner}" + (f" (+{len(names) - 1} altri)" if len(names) > 1 else ""))
    return src


# ------------------------------------------------------------------ Outlook .msg
def _load_msg(path: str) -> Source:
    data = None
    try:
        import extract_msg  # type: ignore

        data = _msg_extract(extract_msg, path)
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001 - file danneggiato: si prova con olefile
        err = str(e)
        data = None
        try:
            data = _msg_olefile(path)
        except Exception:  # noqa: BLE001
            raise LoadError(f"File .msg non leggibile: {err}") from e
    if data is None:
        try:
            data = _msg_olefile(path)
        except ImportError as e:
            raise LoadError("Per i file Outlook .msg serve un modulo in più:  pip install extract-msg") from e
    headers, text, html, attachments = data
    msg = _rebuild(headers, text, html, attachments)
    src = Source(os.path.basename(path), kind="msg", raw=msg)
    src.notes.append("Outlook .msg: messaggio ricostruito da header di trasporto e corpo (DKIM in genere non verificabile)")
    if not headers.strip():
        src.notes.append("il .msg non contiene gli header di trasporto (email mai passata da un server, o bozza)")
    return src


def _msg_extract(extract_msg, path: str):
    m = extract_msg.openMsg(path) if hasattr(extract_msg, "openMsg") else extract_msg.Message(path)
    try:
        headers = ""
        h = getattr(m, "headerText", None) or ""
        if h:
            headers = h
        elif getattr(m, "header", None) is not None:
            headers = str(m.header)
        text = m.body or ""
        html = m.htmlBody or b""
        if isinstance(html, str):
            html = html.encode("utf-8", errors="replace")
        atts = []
        for a in getattr(m, "attachments", []) or []:
            payload = getattr(a, "data", None)
            if isinstance(payload, (bytes, bytearray)):
                atts.append((a.longFilename or a.shortFilename or "allegato", getattr(a, "mimetype", None) or "",
                             bytes(payload)))
        if not headers:
            headers = _synth_headers(m)
        return headers, text, html, atts
    finally:
        try:
            m.close()
        except Exception:  # noqa: BLE001
            pass


def _synth_headers(m) -> str:
    out = []
    for name, attr in (("From", "sender"), ("To", "to"), ("Cc", "cc"), ("Subject", "subject"), ("Date", "date")):
        v = getattr(m, attr, None)
        if v:
            out.append(f"{name}: {v}")
    return "\r\n".join(out)


def _msg_olefile(path: str):
    import olefile  # type: ignore

    ole = olefile.OleFileIO(path)
    try:
        def read(name: str, unicode: bool = True) -> str | bytes:
            if not ole.exists(name):
                return "" if unicode else b""
            b = ole.openstream(name).read()
            return b.decode("utf-16-le", errors="replace").rstrip("\x00") if unicode else b

        headers = read("__substg1.0_007D001F") or read("__substg1.0_007D001E", False).decode("latin-1", "replace")
        text = read("__substg1.0_1000001F")
        html = read("__substg1.0_10130102", False)
        atts = []
        for entry in ole.listdir():
            top = entry[0]
            if top.startswith("__attach_version1.0_") and len(entry) == 2 and entry[1] == "__substg1.0_37010102":
                base = top
                fname = (read(f"{base}/__substg1.0_3707001F") or read(f"{base}/__substg1.0_3704001F") or "allegato")
                mime = read(f"{base}/__substg1.0_370E001F") or ""
                atts.append((fname, mime, ole.openstream([base, "__substg1.0_37010102"]).read()))
        return headers, text, html, atts
    finally:
        ole.close()


def _rebuild(headers: str, text: str, html: bytes, attachments) -> bytes:
    """Header di trasporto + corpo + allegati -> messaggio MIME."""
    hdr_text = headers.replace("\r\n", "\n").strip("\n")
    # gli header di trasporto descrivono il MIME originale: li teniamo tutti tranne quelli del contenuto
    keep = []
    skip = False
    for line in hdr_text.split("\n"):
        if line[:1] in (" ", "\t"):
            if not skip:
                keep.append(line)
            continue
        name = line.split(":", 1)[0].strip().lower()
        skip = name in ("content-type", "content-transfer-encoding", "mime-version")
        if not skip:
            keep.append(line)
    body = EmailMessage(policy=email.policy.default)
    if html:
        body.set_content(text or "", subtype="plain", charset="utf-8")
        body.add_alternative(html.decode("utf-8", errors="replace"), subtype="html", charset="utf-8")
    else:
        body.set_content(text or "", subtype="plain", charset="utf-8")
    for fname, mime, payload in attachments:
        maintype, _s, subtype = (mime or "application/octet-stream").partition("/")
        if body.get_content_maintype() != "multipart" or body.get_content_subtype() != "mixed":
            body.make_mixed()
        body.add_attachment(payload, maintype=maintype or "application", subtype=subtype or "octet-stream",
                            filename=fname)
    mime_part = body.as_bytes(policy=email.policy.SMTP)
    # tolgo dal pezzo MIME gli header che non sono di contenuto (li mettiamo dagli header veri)
    mhead, _sep, mbody = mime_part.partition(b"\r\n\r\n")
    content_headers = [ln for ln in re.split(rb"\r\n(?![ \t])", mhead)
                       if ln.split(b":", 1)[0].strip().lower() in (b"content-type", b"content-transfer-encoding", b"mime-version")]
    head = "\r\n".join(keep).encode("utf-8", errors="replace")
    return head + b"\r\n" + b"\r\n".join(content_headers) + b"\r\n\r\n" + mbody


def parse(raw: bytes) -> email.message.Message:
    """Il messaggio con gli header grezzi (compat32: nessuna "correzione" degli header)."""
    return email.message_from_bytes(raw, policy=email.policy.compat32)


def as_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def iter_bytes_lines(raw: bytes):
    return io.BytesIO(raw)
