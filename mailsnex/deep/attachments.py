# EmailSnex — allegati in profondità.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Tipo reale contro estensione, macro Office (con oletools se installato), PDF con JavaScript o azioni
automatiche (anche dentro gli stream compressi e con i nomi offuscati), archivi annidati e protetti da
password (ZIP, RAR, 7z, GZIP/TAR, ISO), file dentro gli archivi con il loro hash, immagini da passare
al lettore di QR code.

Tutto in memoria, niente viene scritto su disco, aperto o eseguito. La password di un archivio si prova
solo se compare nel testo dell'email (è il trucco usato per non far leggere l'allegato all'antivirus).
"""
from __future__ import annotations

import hashlib
import io
import logging
import re
import struct
import tarfile
import zipfile
import zlib

from ..i18n import tr
from . import finding

MAX_DEPTH = 4                    # archivio dentro archivio dentro…
MAX_ENTRIES = 400                # file elencati in totale
MAX_INNER = 25 * 1024 * 1024     # byte letti per un file interno
MAX_TOTAL = 120 * 1024 * 1024    # byte letti in tutto
MAX_IMAGES = 24

# famiglia -> estensioni coerenti
EXT_OK = {
    "exe": {".exe", ".scr", ".com", ".pif", ".cpl", ".sys", ".efi", ".ocx", ".dll", ".msi"},
    "dll": {".dll", ".ocx", ".cpl", ".sys", ".drv", ".xll", ".exe"},
    "elf": {".elf", ".so", ".bin", ""}, "macho": {".dylib", ".bin", ".app", ""},
    "pdf": {".pdf", ".ai"},
    "zip": {".zip", ".jar", ".apk", ".xpi", ".crx", ".nupkg", ".whl", ".kmz", ".epub", ".appx", ".msix", ".ipa", ".cbz"},
    "docx": {".docx", ".dotx"}, "docm": {".docm", ".dotm", ".docx"}, "xlsx": {".xlsx", ".xltx"},
    "xlsm": {".xlsm", ".xltm", ".xlam", ".xlsx"}, "xlsb": {".xlsb"}, "pptx": {".pptx", ".potx", ".ppsx"},
    "pptm": {".pptm", ".potm", ".ppsm", ".pptx"}, "odf": {".odt", ".ods", ".odp", ".odg", ".ott", ".ots"},
    "jar": {".jar", ".zip"}, "apk": {".apk", ".zip", ".jar"},
    "ole-doc": {".doc", ".dot", ".wps"}, "ole-xls": {".xls", ".xlt", ".xla"}, "ole-ppt": {".ppt", ".pps", ".pot"},
    "msi": {".msi", ".msp", ".mst"}, "msg": {".msg", ".oft"}, "ole": {".doc", ".xls", ".ppt", ".msg", ".msi", ".pub", ".vsd", ".db"},
    "rtf": {".rtf", ".doc"}, "rar": {".rar", ".r00", ".cbr"}, "7z": {".7z"}, "gz": {".gz", ".tgz", ".gzip"},
    "bz2": {".bz2", ".tbz2"}, "xz": {".xz", ".txz"}, "tar": {".tar"}, "cab": {".cab"}, "iso": {".iso", ".img", ".udf"},
    "vhd": {".vhd", ".vhdx"}, "lnk": {".lnk"}, "one": {".one", ".onepkg"}, "chm": {".chm"},
    "png": {".png"}, "jpg": {".jpg", ".jpeg", ".jpe", ".jfif"}, "gif": {".gif"}, "bmp": {".bmp", ".dib"},
    "webp": {".webp"}, "tiff": {".tif", ".tiff"}, "ico": {".ico", ".cur"}, "svg": {".svg", ".svgz"},
    "html": {".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml", ".hta", ".svg", ".xml", ".aspx", ".php"},
    "eml": {".eml", ".msg", ".txt", ".mht"}, "class": {".class"},
}
FAMILY_NAME = {
    "exe": "eseguibile Windows (PE)", "dll": "libreria Windows (DLL)", "elf": "eseguibile Linux (ELF)",
    "macho": "eseguibile macOS (Mach-O)", "pdf": "PDF", "zip": "archivio ZIP", "docx": "Word (DOCX)",
    "docm": "Word con macro (DOCM)", "xlsx": "Excel (XLSX)", "xlsm": "Excel con macro (XLSM)", "xlsb": "Excel binario (XLSB)",
    "pptx": "PowerPoint (PPTX)", "pptm": "PowerPoint con macro (PPTM)", "odf": "OpenDocument", "jar": "Java (JAR)",
    "apk": "app Android (APK)", "ole-doc": "Word 97-2003 (DOC)", "ole-xls": "Excel 97-2003 (XLS)",
    "ole-ppt": "PowerPoint 97-2003 (PPT)", "msi": "pacchetto di installazione (MSI)", "msg": "messaggio Outlook (MSG)",
    "ole": "documento OLE", "rtf": "RTF", "rar": "archivio RAR", "7z": "archivio 7-Zip", "gz": "GZIP", "bz2": "BZIP2",
    "xz": "XZ", "tar": "archivio TAR", "cab": "archivio CAB", "iso": "immagine disco ISO", "vhd": "disco virtuale VHD",
    "lnk": "collegamento Windows (LNK)", "one": "OneNote", "chm": "guida compilata (CHM)", "png": "PNG", "jpg": "JPEG",
    "gif": "GIF", "bmp": "BMP", "webp": "WEBP", "tiff": "TIFF", "ico": "icona", "svg": "SVG", "html": "pagina HTML",
    "eml": "email", "class": "Java class", "js": "script JavaScript", "vbs": "script VBScript", "ps1": "script PowerShell",
    "bat": "script batch", "hta": "applicazione HTML (HTA)", "text": "testo",
}
SCRIPT_EXT = {"js": {".js", ".jse", ".mjs", ".txt"}, "vbs": {".vbs", ".vbe", ".txt"}, "ps1": {".ps1", ".psm1", ".txt"},
              "bat": {".bat", ".cmd", ".txt"}, "hta": {".hta", ".html", ".htm"}, "text": set()}
EXT_OK.update(SCRIPT_EXT)
EXECUTABLE = {"exe", "dll", "elf", "macho", "msi", "lnk", "js", "vbs", "ps1", "bat", "hta", "chm", "jar", "apk", "one", "class"}
ARCHIVES = {"zip", "rar", "7z", "gz", "bz2", "xz", "tar", "cab", "iso", "vhd"}
OFFICE_ZIP = {"docx", "docm", "xlsx", "xlsm", "xlsb", "pptx", "pptm"}
DANGER_NAME = re.compile(r"(?i)\.(exe|scr|com|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|msi|ps1|lnk|jar|cpl|dll|iso|img|vhdx?|"
                         r"one|xll|chm|docm|xlsm|pptm|dotm|xlam|reg|url|scf|html?|svg)$")
_PW_WORDS = (r"(?:password|passwort|parola d'ordine|mot de passe|contrase(?:ñ|n)a|wachtwoord|hasło|κωδικός|"
             r"fjalëkalim\w*|pass(?:code)?|pwd|pw|kennwort|clave|codice(?: di apertura)?|pin)")
PASSWORD_RE = (
    # "password dell'archivio: Fx7741", "Passwort für die Datei = abc123"
    re.compile(_PW_WORDS + r"[^:=\n]{0,40}?[:=]\s*[\"'«“]?([^\s\"'»”<>]{3,40})", re.I),
    # "the password is Fx7741", "la password è Fx7741"
    re.compile(_PW_WORDS + r"\s+(?:is|è|ist|est|es|jest|είναι|është)\s*:?\s*[\"'«“]?([^\s\"'»”<>]{3,40})", re.I),
)
SCRIPT_BAD = re.compile(r"(?i)(wscript\.shell|shell\.application|activexobject|createobject|powershell|"
                        r"invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|bitsadmin|certutil|"
                        r"mshta|rundll32|regsvr32|frombase64string|\beval\s*\(|unescape\s*\(|string\.fromcharcode|"
                        r"xmlhttp|adodb\.stream|savetofile|cmd(?:\.exe)?\s*/c|start-process|-enc(?:odedcommand)?\b|"
                        r"curl\s|wget\s)")
SMUGGLE = re.compile(r"(?i)(msSaveOrOpenBlob|createObjectURL|new\s+Blob\s*\(|\.download\s*=|atob\s*\(|"
                     r"Uint8Array|navigator\.msSaveBlob|application/octet-stream|data:application/)")
PDF_KEYS = ("/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/SubmitForm", "/XFA",
            "/AcroForm", "/RichMedia", "/ImportData", "/GoToE", "/GoToR")


# ====================================================================== tipo reale
def real_type(data: bytes, name: str = "") -> str:
    """Famiglia del file dai byte (non dall'estensione)."""
    d = data
    if not d:
        return ""
    if d[:2] == b"MZ":
        return _pe_kind(d)
    if d[:4] == b"\x7fELF":
        return "elf"
    if d[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if d[:4] == b"\xca\xfe\xba\xbe":
        return "class" if len(d) > 8 and struct.unpack(">H", d[6:8])[0] >= 45 else "macho"
    if d[:5] == b"%PDF-" or b"%PDF-" in d[:1024]:
        return "pdf"
    if d[:4] == b"PK\x03\x04" or d[:4] == b"PK\x05\x06":
        return _zip_kind(d)
    if d[:7] == b"Rar!\x1a\x07":
        return "rar"
    if d[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if d[:2] == b"\x1f\x8b":
        return "gz"
    if d[:3] == b"BZh":
        return "bz2"
    if d[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if d[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _ole_kind(d)
    if d[:5] == b"{\\rtf" or d[:4] == b"{\\rt":
        return "rtf"
    if d[:4] == b"MSCF":
        return "cab"
    if d[:4] == b"ITSF":
        return "chm"
    if d[:20] == b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F":
        return "lnk"
    if d[:16] == bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3"):
        return "one"
    if len(d) > 0x8006 and d[0x8001:0x8006] == b"CD001":
        return "iso"
    if d[:8] == b"conectix" or d[-512:-504] == b"conectix" or d[:8] == b"vhdxfile":
        return "vhd"
    if len(d) > 262 and d[257:262] == b"ustar":
        return "tar"
    if d[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if d[:3] == b"\xff\xd8\xff":
        return "jpg"
    if d[:4] == b"GIF8":
        return "gif"
    if d[:2] == b"BM" and len(d) > 14 and struct.unpack("<I", d[2:6])[0] in (len(d), 0):
        return "bmp"
    if d[:4] == b"RIFF" and d[8:12] == b"WEBP":
        return "webp"
    if d[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if d[:4] == b"\x00\x00\x01\x00":
        return "ico"
    return _text_kind(d, name)


def _pe_kind(d: bytes) -> str:
    try:
        off = struct.unpack("<I", d[0x3C:0x40])[0]
        if d[off:off + 4] == b"PE\x00\x00":
            chars = struct.unpack("<H", d[off + 22:off + 24])[0]
            return "dll" if chars & 0x2000 else "exe"
    except struct.error:
        pass
    return "exe"


def _zip_kind(d: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(d)) as z:
            names = z.namelist()
            low = [n.lower() for n in names]
            if "mimetype" in low:
                try:
                    if z.read("mimetype").startswith(b"application/vnd.oasis.opendocument"):
                        return "odf"
                except Exception:  # noqa: BLE001
                    pass
            if "[content_types].xml" in low:
                macro = any(n.endswith("vbaproject.bin") for n in low) or any("macrosheets/" in n for n in low)
                if any(n.startswith("word/") for n in low):
                    return "docm" if macro else "docx"
                if any(n.startswith("xl/") for n in low):
                    if any(n.endswith(".bin") and n.startswith("xl/worksheets/") for n in low) or "xl/workbook.bin" in low:
                        return "xlsb"
                    return "xlsm" if macro else "xlsx"
                if any(n.startswith("ppt/") for n in low):
                    return "pptm" if macro else "pptx"
            if "androidmanifest.xml" in low and "classes.dex" in low:
                return "apk"
            if "meta-inf/manifest.mf" in low and any(n.endswith(".class") for n in low):
                return "jar"
    except Exception:  # noqa: BLE001
        pass
    return "zip"


def _ole_kind(d: bytes) -> str:
    try:
        import olefile  # type: ignore
        with olefile.OleFileIO(io.BytesIO(d)) as o:
            streams = ["/".join(s).lower() for s in o.listdir(streams=True, storages=True)]
            if "worddocument" in streams:
                return "ole-doc"
            if "workbook" in streams or "book" in streams:
                return "ole-xls"
            if "powerpoint document" in streams:
                return "ole-ppt"
            if any(s.startswith("__substg1.0_") for s in streams):
                return "msg"
            if any("\x05summaryinformation" in s for s in streams) and any(ord(c) > 0x3800 for s in streams for c in s):
                return "msi"
    except Exception:  # noqa: BLE001
        pass
    if b"W\x00o\x00r\x00d\x00D\x00o\x00c\x00u\x00m\x00e\x00n\x00t" in d:
        return "ole-doc"
    if b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in d:
        return "ole-xls"
    if b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t" in d:
        return "ole-ppt"
    if b"_\x00_\x00s\x00u\x00b\x00s\x00t\x00g\x001" in d:
        return "msg"
    return "ole"


def _text_kind(d: bytes, name: str) -> str:
    head = d[:4096]
    if b"\x00" in head[:1024]:
        return ""
    t = head.decode("utf-8", errors="replace").lstrip("﻿ \t\r\n").lower()
    if t.startswith("<svg") or (t.startswith("<?xml") and "<svg" in t[:1500]):
        return "svg"
    if t.startswith(("<!doctype html", "<html", "<head", "<body", "<script", "<meta", "<iframe", "<form")) or \
            re.search(r"<(html|script|body)\b", t[:2000]):
        return "hta" if "<hta:application" in t else "html"
    if re.match(r"^(received|return-path|from|delivered-to|x-[\w-]+|mime-version|message-id):", t):
        return "eml"
    low_name = (name or "").lower()
    if re.search(r"(?i)(wscript|activexobject|createobject\(|function\s*\(|var\s+\w+\s*=|document\.|window\.)", t) and \
            not low_name.endswith((".txt", ".csv", ".json", ".md")):
        return "vbs" if re.search(r"(?i)\b(dim|set\s+\w+\s*=\s*createobject|end sub|wscript\.echo)\b", t) else "js"
    if re.search(r"(?i)(\$[a-z_]+\s*=|invoke-|new-object\s|-encodedcommand|\[system\.)", t):
        return "ps1"
    if re.match(r"(?i)^(@echo off|rem |set |cmd /c|start )", t):
        return "bat"
    return "text"


def ext_of(name: str) -> str:
    m = re.search(r"(\.[a-z0-9]{1,6})$", (name or "").lower().strip().rstrip(".").replace("‮", ""))
    return m.group(1) if m else ""


# ====================================================================== analisi di un file (ricorsiva)
class _Budget:
    def __init__(self, passwords: list[str]):
        self.entries = 0
        self.bytes = 0
        self.images: list[tuple[str, bytes]] = []
        self.passwords = passwords
        self.truncated = False

    def take(self, n: int) -> bool:
        if self.bytes + n > MAX_TOTAL or self.entries >= MAX_ENTRIES:
            self.truncated = True
            return False
        self.bytes += n
        self.entries += 1
        return True


def analyze(rep) -> dict:
    atts = rep.content.attachments
    text = (rep.subject or "") + "\n" + (rep.content.text or "")
    passwords = _passwords(text)
    budget = _Budget(passwords)
    items = []
    for a in atts:
        data = getattr(a, "data", b"") or b""
        info = inspect(a.filename, data, budget, depth=0, declared=a.content_type)
        info["sha256"] = a.sha256
        items.append(info)
    # immagini incorporate nell'HTML (data:image/…;base64)
    for i, (mime, raw) in enumerate(_data_images(rep.content.html or "")):
        if len(budget.images) < MAX_IMAGES:
            budget.images.append((f"html-data-image-{i + 1}.{mime}", raw))
    out = {"items": items, "passwords_in_text": passwords[:5], "truncated": budget.truncated,
           "engines": {"oletools": _has_oletools()}, "findings": []}
    # hash di tutti i file interni (per servizi esterni ed export IOC)
    out["hashes"] = [{"name": e["path"], "sha256": e["sha256"], "md5": e.get("md5", ""), "sha1": e.get("sha1", ""),
                      "parent": it["filename"], "type": e.get("type", "")}
                     for it in items for e in _walk_entries(it) if e.get("sha256")]
    # QR code nelle immagini (allegati, archivi, documenti, PDF, HTML)
    from .links import decode_qr, qr_engine
    qr = []
    for where, img in budget.images:
        for url in decode_qr(img):
            qr.append({"where": where, "data": url})
    out["qr"] = qr
    out["qr_engine"] = qr_engine()
    out["images_scanned"] = len(budget.images)
    out["findings"] = _findings(atts, items, out)
    return out


def _has_oletools() -> bool:
    try:
        import oletools.olevba  # type: ignore  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _walk_entries(item: dict):
    for e in (item.get("archive") or {}).get("entries", []):
        yield e


def inspect(name: str, data: bytes, budget: _Budget, depth: int = 0, declared: str = "") -> dict:
    fam = real_type(data, name)
    ext = ext_of(name)
    info: dict = {"filename": name, "size": len(data), "declared_type": declared, "ext": ext, "family": fam,
                  "real_type": tr(FAMILY_NAME.get(fam, fam or "sconosciuto")), "depth": depth}
    info["ext_ok"] = _ext_ok(fam, ext)
    if fam in ("png", "jpg", "gif", "bmp", "webp", "tiff") and len(budget.images) < MAX_IMAGES:
        budget.images.append((name, data))
    if fam in OFFICE_ZIP or fam in ("ole-doc", "ole-xls", "ole-ppt", "ole", "rtf"):
        if fam != "rtf":  # un RTF non può contenere macro VBA: si cercano solo gli oggetti incorporati
            info["macros"] = macros(name, data, fam)
        info["office"] = office_objects(data, fam, budget, name)
    if fam == "pdf":
        info["pdf"] = pdf_scan(data, budget, name)
    if fam in ("html", "hta", "svg"):
        info["html"] = html_attachment(data)
    if fam in ("js", "vbs", "ps1", "bat", "hta"):
        txt = data[:400_000].decode("utf-8", errors="replace")
        info["script"] = {"keywords": sorted({m.group(1).lower() for m in SCRIPT_BAD.finditer(txt)})[:15]}
    if fam == "lnk":
        info["lnk"] = lnk_info(data)
    if fam == "one":
        info["onenote"] = {"embedded_files": data.count(bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac"))}
    if fam in ARCHIVES and depth < MAX_DEPTH:
        info["archive"] = archive(name, data, fam, budget, depth)
    return info


def _ext_ok(fam: str, ext: str) -> bool:
    if not fam or fam == "text" or not ext:
        return True
    ok = EXT_OK.get(fam)
    if ok is None:
        return True
    if ext in (".txt", ".dat", ".bin", ".tmp", ".eml") and fam in ("text", "eml"):
        return True
    return ext in ok


# ---------------------------------------------------------------------- Office
def macros(name: str, data: bytes, fam: str) -> dict:
    res = {"engine": "", "vba": False, "xlm": False, "autoexec": [], "suspicious": [], "iocs": [], "modules": 0}
    try:
        from oletools.olevba import VBA_Parser  # type: ignore
        logging.getLogger("olevba").setLevel(logging.CRITICAL)
        res["engine"] = "oletools"
        vp = VBA_Parser(name or "file", data=data)
        try:
            res["vba"] = bool(vp.detect_vba_macros())
            try:
                res["xlm"] = bool(vp.detect_xlm_macros())
            except Exception:  # noqa: BLE001
                pass
            if res["vba"] or res["xlm"]:
                try:
                    res["modules"] = sum(1 for _m in vp.extract_macros())
                except Exception:  # noqa: BLE001
                    pass
                for kw_type, keyword, _desc in vp.analyze_macros() or []:
                    k = str(keyword)[:80]
                    if kw_type == "AutoExec":
                        res["autoexec"].append(k)
                    elif kw_type == "Suspicious":
                        res["suspicious"].append(k)
                    elif kw_type == "IOC":
                        res["iocs"].append(k)
        finally:
            try:
                vp.close()
            except Exception:  # noqa: BLE001
                pass
    except ImportError:
        res["engine"] = "heuristic"
        low = data
        if fam in OFFICE_ZIP:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    names = [n.lower() for n in z.namelist()]
                res["vba"] = any(n.endswith("vbaproject.bin") for n in names)
                res["xlm"] = any("macrosheets/" in n for n in names)
            except Exception:  # noqa: BLE001
                pass
        else:
            res["vba"] = b"_VBA_PROJECT" in low or b"V\x00B\x00A\x00" in low
            res["xlm"] = b"Excel 4.0" in low
            for k in (b"AutoOpen", b"Document_Open", b"Workbook_Open", b"Auto_Open", b"AutoExec", b"Document_Close"):
                if k in low:
                    res["autoexec"].append(k.decode())
            for k in (b"Shell", b"WScript", b"CreateObject", b"PowerShell", b"URLDownloadToFile", b"XMLHTTP",
                      b"ADODB.Stream", b"Environ", b"Chr(", b"StrReverse", b"CallByName"):
                if k in low:
                    res["suspicious"].append(k.decode())
    except Exception as e:  # noqa: BLE001 - file Office malformato: si riporta e si va avanti
        res["error"] = f"{type(e).__name__}: {e}"[:200]
    for k in ("autoexec", "suspicious", "iocs"):
        res[k] = list(dict.fromkeys(res[k]))[:20]
    return res


def office_objects(data: bytes, fam: str, budget: _Budget, parent: str) -> dict:
    """Modello remoto (template injection), oggetti esterni / OLE incorporati, campi DDE, Equation Editor."""
    res = {"remote_template": [], "external": [], "dde": [], "embedded": 0, "equation_editor": False, "activex": 0}
    if fam in OFFICE_ZIP:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for n in z.namelist():
                    low = n.lower()
                    if low.endswith(".rels"):
                        x = z.read(n).decode("utf-8", errors="replace")
                        for m in re.finditer(r"<Relationship\b[^>]*>", x, re.I):
                            tag = m.group(0)
                            if re.search(r'TargetMode\s*=\s*"External"', tag, re.I):
                                tgt = (re.search(r'Target\s*=\s*"([^"]+)"', tag, re.I) or [None, ""])[1]
                                typ = (re.search(r'Type\s*=\s*"([^"]+)"', tag, re.I) or [None, ""])[1].rsplit("/", 1)[-1]
                                if typ.lower() in ("hyperlink",):
                                    continue
                                if typ.lower() in ("attachedtemplate", "frame", "subdocument"):
                                    res["remote_template"].append(tgt[:300])
                                else:
                                    res["external"].append(f"{typ}: {tgt[:300]}")
                    elif low.endswith(".xml") and ("document" in low or "sheet" in low or "slide" in low):
                        x = z.read(n)[:3_000_000].decode("utf-8", errors="replace")
                        for m in re.finditer(r"(?i)\b(DDEAUTO|DDE)\b\s+([^<]{0,160})", x):
                            res["dde"].append((m.group(1) + " " + re.sub(r"\s+", " ", m.group(2))).strip()[:160])
                    elif "embeddings/" in low or low.endswith((".bin",)) and "oleobject" in low:
                        res["embedded"] += 1
                        if "embeddings/" in low:
                            inner = z.read(n)
                            if b"Equation.3" in inner or bytes.fromhex("02ce020000000000c000000000000046") in inner:
                                res["equation_editor"] = True
                    elif "activex/" in low and low.endswith(".xml"):
                        res["activex"] += 1
                    elif "media/" in low and low.rsplit(".", 1)[-1] in ("png", "jpg", "jpeg", "gif", "bmp") and \
                            len(budget.images) < MAX_IMAGES:
                        try:
                            budget.images.append((f"{parent}/{n}", z.read(n)))
                        except Exception:  # noqa: BLE001
                            pass
        except Exception:  # noqa: BLE001
            pass
    elif fam == "rtf":
        low = data[:20_000_000].lower()
        res["embedded"] = low.count(b"\\objdata") + low.count(b"\\objemb")
        res["equation_editor"] = b"equation.3" in low or b"0002ce02" in low or b"\\objupdate" in low and b"\\objdata" in low
        for m in re.finditer(rb"(?i)\\\*\\template\s+([^}]{4,300})", data[:5_000_000]):
            res["remote_template"].append(m.group(1).decode("latin-1", errors="replace").strip())
        for m in re.finditer(rb"(?i)\b(DDEAUTO)\b([^}]{0,160})", data[:5_000_000]):
            res["dde"].append(m.group(0).decode("latin-1", errors="replace")[:160])
    else:
        res["equation_editor"] = b"Equation.3" in data or bytes.fromhex("02ce020000000000c000000000000046") in data
        res["embedded"] = data.count(b"\x01\x00O\x00l\x00e\x001\x000\x00N\x00a\x00t\x00i\x00v\x00e")
    for k in ("remote_template", "external", "dde"):
        res[k] = list(dict.fromkeys(res[k]))[:10]
    return res


# ---------------------------------------------------------------------- PDF
_PDF_NAME = re.compile(rb"/(?:[A-Za-z0-9_.+\-]|#[0-9A-Fa-f]{2})+")
_PDF_STREAM = re.compile(rb"<<(.{0,2000}?)>>\s*stream\r?\n", re.S)


def _unhex_name(b: bytes) -> bytes:
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), b)


def pdf_scan(data: bytes, budget: _Budget, parent: str) -> dict:
    res = {"keys": {}, "obfuscated": [], "js_in_streams": False, "encrypted": b"/Encrypt" in data,
           "uris": [], "pages": len(re.findall(rb"/Type\s*/Page\b", data)), "streams": 0, "js_snippets": []}
    counts: dict[str, int] = {}

    def scan(buf: bytes, in_stream: bool):
        for m in _PDF_NAME.finditer(buf):
            raw = m.group(0)
            nm = _unhex_name(raw).decode("latin-1")
            if nm in PDF_KEYS:
                counts[nm] = counts.get(nm, 0) + 1
                if b"#" in raw:
                    res["obfuscated"].append(raw.decode("latin-1")[:40])
                if in_stream and nm in ("/JavaScript", "/JS"):
                    res["js_in_streams"] = True
        for m in re.finditer(rb"/URI\s*\(((?:\\.|[^\\)]){4,600})\)", buf):
            res["uris"].append(_pdf_str(m.group(1)))
        for m in re.finditer(rb"/JS\s*\(((?:\\.|[^\\)]){1,400})", buf):
            res["js_snippets"].append(_pdf_str(m.group(1))[:200])

    scan(data[:40_000_000], False)
    for m in list(_PDF_STREAM.finditer(data))[:600]:
        dic = m.group(1)
        start = m.end()
        end = data.find(b"endstream", start)
        if end < 0:
            continue
        raw = data[start:end]
        res["streams"] += 1
        filt = re.search(rb"/Filter\s*(\[[^\]]*\]|/\w+)", dic)
        filt = filt.group(1) if filt else b""
        if b"/DCTDecode" in filt and raw[:3] == b"\xff\xd8\xff":
            if len(budget.images) < MAX_IMAGES and len(raw) < 8_000_000:
                budget.images.append((f"{parent}#jpeg", raw.rstrip(b"\r\n")))
            continue
        if b"/FlateDecode" in filt or b"/Fl" in filt:
            try:
                dec = zlib.decompressobj().decompress(raw, 30_000_000)
            except Exception:  # noqa: BLE001
                continue
            if b"/Image" in dic and len(budget.images) < MAX_IMAGES:
                img = _pdf_raw_image(dic, dec)
                if img:
                    budget.images.append((f"{parent}#image", img))
                continue
            scan(dec, True)
            if res["js_in_streams"] is False and re.search(rb"(?i)app\.launchURL|this\.exportDataObject|util\.printf\(|"
                                                           rb"eval\(|unescape\(", dec):
                res["js_in_streams"] = True
    res["keys"] = counts
    res["uris"] = list(dict.fromkeys(u for u in res["uris"] if u))[:50]
    res["obfuscated"] = list(dict.fromkeys(res["obfuscated"]))[:10]
    res["js_snippets"] = list(dict.fromkeys(res["js_snippets"]))[:5]
    return res


def _pdf_str(b: bytes) -> str:
    b = re.sub(rb"\\([()\\])", rb"\1", b)
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", errors="replace")
    return b.decode("latin-1", errors="replace").strip()


def _pdf_raw_image(dic: bytes, dec: bytes) -> bytes | None:
    """Immagine Flate non compressa a PNG (per il lettore di QR): solo RGB/Gray a 8 bit."""
    try:
        w = int(re.search(rb"/Width\s+(\d+)", dic).group(1))
        h = int(re.search(rb"/Height\s+(\d+)", dic).group(1))
        bpc = int((re.search(rb"/BitsPerComponent\s+(\d+)", dic) or [0, b"8"])[1])
        cs = re.search(rb"/ColorSpace\s*/(\w+)", dic)
        mode = {b"DeviceRGB": "RGB", b"DeviceGray": "L"}.get(cs.group(1) if cs else b"", "")
        if not mode or w * h > 25_000_000:
            return None
        from PIL import Image
        if bpc == 1:
            img = Image.frombytes("1", (w, h), dec[: (w + 7) // 8 * h])
        elif bpc == 8:
            n = w * h * (3 if mode == "RGB" else 1)
            if len(dec) < n:
                return None
            img = Image.frombytes(mode, (w, h), dec[:n])
        else:
            return None
        out = io.BytesIO()
        img.save(out, "PNG")
        return out.getvalue()
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------- HTML / LNK
def html_attachment(data: bytes) -> dict:
    t = data[:3_000_000].decode("utf-8", errors="replace")
    low = t.lower()
    smug = sorted({m.group(1) for m in SMUGGLE.finditer(t)})
    return {"smuggling": len(smug) >= 2 and ("blob" in " ".join(smug).lower() or "msSave" in " ".join(smug)),
            "smuggling_markers": smug[:8],
            "form": "<form" in low, "password_field": bool(re.search(r"type\s*=\s*[\"']?password", low)),
            "redirect": bool(re.search(r"(window\.location|location\.href|location\.replace|http-equiv\s*=\s*[\"']?refresh)", low)),
            "scripts": low.count("<script"),
            "obfuscation": sorted({m.group(1).lower() for m in re.finditer(
                r"(?i)(atob\s*\(|unescape\s*\(|eval\s*\(|string\.fromcharcode|document\.write\s*\(|\\x[0-9a-f]{2}\\x)", t)})[:8],
            "urls": list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>()]{4,300}", t)))[:30]}


def lnk_info(data: bytes) -> dict:
    """Destinazione e argomenti di un collegamento .lnk (le stringhe leggibili, senza interpretarlo tutto)."""
    strs = [s.decode("utf-16-le", errors="ignore") for s in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)]
    strs += [s.decode("latin-1") for s in re.findall(rb"[\x20-\x7e]{6,}", data)]
    target = next((s for s in strs if re.search(r"(?i)\.(exe|cmd|bat|ps1|vbs|js|hta|dll|msi)\b", s)), "")
    args = next((s for s in strs if re.search(r"(?i)(powershell|cmd|/c |-enc|http|mshta|rundll32|\\\\)", s) and s != target), "")
    return {"target": target[:300], "arguments": args[:500],
            "suspicious": sorted({m.group(1).lower() for s in strs for m in SCRIPT_BAD.finditer(s)})[:10]}


# ---------------------------------------------------------------------- archivi
def archive(name: str, data: bytes, fam: str, budget: _Budget, depth: int) -> dict:
    res = {"format": fam, "encrypted": False, "aes": False, "password": "", "entries": [], "nested": 0,
           "listed": True, "error": ""}
    try:
        if fam == "zip":
            _zip(name, data, budget, depth, res)
        elif fam == "rar":
            _rar(data, res)
        elif fam == "7z":
            _7z(data, res)
        elif fam in ("gz", "bz2", "xz"):
            _single(name, data, fam, budget, depth, res)
        elif fam == "tar":
            _tar(name, data, budget, depth, res)
        elif fam == "iso":
            _iso(name, data, budget, depth, res)
        else:
            res["listed"] = False
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"[:200]
    res["nested"] = sum(1 for e in res["entries"] if e.get("family") in ARCHIVES)
    return res


def _entry(path: str, data: bytes | None, budget: _Budget, depth: int, encrypted: bool = False, size: int = 0) -> dict:
    e = {"path": path, "size": size if data is None else len(data), "encrypted": encrypted, "depth": depth + 1,
         "dangerous_name": bool(DANGER_NAME.search(path or ""))}
    if data is not None:
        e.update(sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
                 sha1=hashlib.sha1(data).hexdigest())
        sub = inspect(path.rsplit("/", 1)[-1], data, budget, depth + 1)
        e.update(family=sub["family"], type=sub["real_type"], ext_ok=sub["ext_ok"])
        for k in ("macros", "office", "pdf", "html", "script", "lnk", "onenote"):
            if k in sub:
                e[k] = sub[k]
        if "archive" in sub:
            e["archive"] = {k: v for k, v in sub["archive"].items() if k != "entries"}
            e["children"] = sub["archive"]["entries"]
    return e


def _flatten(entries: list[dict], prefix: str = "") -> list[dict]:
    out = []
    for e in entries:
        kids = e.pop("children", None)
        e["path"] = prefix + e["path"]
        out.append(e)
        if kids:
            out += _flatten(kids, e["path"] + " › ")
    return out


def _zip(name: str, data: bytes, budget: _Budget, depth: int, res: dict) -> None:
    entries = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        enc = [i for i in infos if i.flag_bits & 0x1]
        res["encrypted"] = bool(enc)
        res["aes"] = any(i.compress_type == 99 for i in infos)
        pwd = None
        if enc and not res["aes"] and budget.passwords:
            for p in budget.passwords:
                try:
                    z.read(enc[0], pwd=p.encode())
                    pwd = p
                    break
                except Exception:  # noqa: BLE001
                    continue
        res["password"] = pwd or ""
        for i in infos:
            if not budget.take(min(i.file_size, MAX_INNER)):
                break
            blob = None
            is_enc = bool(i.flag_bits & 0x1)
            if i.file_size <= MAX_INNER and (not is_enc or pwd):
                try:
                    blob = z.read(i, pwd=pwd.encode() if (is_enc and pwd) else None)
                except Exception:  # noqa: BLE001
                    blob = None
            entries.append(_entry(i.filename, blob, budget, depth, is_enc, i.file_size))
    res["entries"] = _flatten(entries)


def _tar(name: str, data: bytes, budget: _Budget, depth: int, res: dict) -> None:
    entries = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
        for m in t.getmembers():
            if not m.isfile():
                continue
            if not budget.take(min(m.size, MAX_INNER)):
                break
            blob = None
            if m.size <= MAX_INNER:
                f = t.extractfile(m)
                blob = f.read() if f else None
            entries.append(_entry(m.name, blob, budget, depth, False, m.size))
    res["entries"] = _flatten(entries)


def _single(name: str, data: bytes, fam: str, budget: _Budget, depth: int, res: dict) -> None:
    import bz2
    import gzip
    import lzma
    inner_name = re.sub(r"(?i)\.(gz|tgz|gzip|bz2|tbz2|xz|txz)$", "", name.rsplit("/", 1)[-1]) or "file"
    try:
        if fam == "gz":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                blob = g.read(MAX_INNER + 1)
                if len(data) > 10 and data[3] & 0x08:
                    end = data.index(b"\x00", 10)
                    inner_name = data[10:end].decode("latin-1") or inner_name
        elif fam == "bz2":
            blob = bz2.BZ2Decompressor().decompress(data, MAX_INNER + 1)
        else:
            blob = lzma.LZMADecompressor().decompress(data, MAX_INNER + 1)
    except Exception as e:  # noqa: BLE001
        res["error"] = str(e)[:200]
        return
    if len(blob) > MAX_INNER:
        res["error"] = tr("contenuto troppo grande, letto in parte")
        blob = blob[:MAX_INNER]
    if real_type(blob) == "tar":
        _tar(name, blob, budget, depth, res)
        return
    if budget.take(len(blob)):
        res["entries"] = _flatten([_entry(inner_name, blob, budget, depth)])


def _rar(data: bytes, res: dict) -> None:
    """Nomi e cifratura di un RAR 4 / 5, senza decomprimere (serve unrar)."""
    names, enc = [], False
    if data[:8] == b"Rar!\x1a\x07\x01\x00":           # RAR 5
        pos = 8

        def vint(p):
            v = sh = 0
            while p < len(data):
                b = data[p]
                p += 1
                v |= (b & 0x7F) << sh
                sh += 7
                if not b & 0x80:
                    break
            return v, p
        for _ in range(2000):
            if pos + 7 > len(data):
                break
            p = pos + 4
            hsize, p = vint(p)
            hstart = p
            htype, p = vint(p)
            hflags, p = vint(p)
            extra = dsize = 0
            if hflags & 1:
                extra, p = vint(p)
            if hflags & 2:
                dsize, p = vint(p)
            if htype == 4:                       # header di cifratura dell'archivio: anche i nomi sono cifrati
                enc = True
                res["listed"] = False
                break
            if htype == 2:
                fflags, p = vint(p)
                usize, p = vint(p)
                _attr, p = vint(p)
                if fflags & 2:
                    p += 4
                if fflags & 4:
                    p += 4
                _ci, p = vint(p)
                _os, p = vint(p)
                nlen, p = vint(p)
                nm = data[p:p + nlen].decode("utf-8", errors="replace")
                ex = data[hstart + hsize - extra:hstart + hsize] if extra else b""
                fenc = bool(ex) and _rar5_has_crypt(ex)
                enc = enc or fenc
                names.append({"path": nm, "size": usize, "encrypted": fenc, "depth": 1,
                              "dangerous_name": bool(DANGER_NAME.search(nm))})
            if htype == 5:
                break
            pos = hstart + hsize + dsize
    else:                                                # RAR 4
        pos = 7
        for _ in range(2000):
            if pos + 7 > len(data):
                break
            _crc, htype, flags, hsize = struct.unpack("<HBHH", data[pos:pos + 7])
            if hsize < 7:
                break
            add = 0
            if htype == 0x73 and flags & 0x0080:
                enc = True
                res["listed"] = False
                break
            if htype == 0x74:
                pack, unp = struct.unpack("<II", data[pos + 7:pos + 15])
                nlen = struct.unpack("<H", data[pos + 26:pos + 28])[0]
                off = pos + 32 + (8 if flags & 0x100 else 0)
                nm = data[off:off + nlen].split(b"\x00")[0].decode("utf-8", errors="replace")
                fenc = bool(flags & 0x04)
                enc = enc or fenc
                names.append({"path": nm, "size": unp, "encrypted": fenc, "depth": 1,
                              "dangerous_name": bool(DANGER_NAME.search(nm))})
                add = pack
            elif flags & 0x8000:
                add = struct.unpack("<I", data[pos + 7:pos + 11])[0]
            if htype == 0x7B:
                break
            pos += hsize + add
    res["encrypted"], res["entries"] = enc, names[:MAX_ENTRIES]


def _rar5_has_crypt(extra: bytes) -> bool:
    p = 0
    while p < len(extra):
        size = typ = sh = 0
        while p < len(extra):
            b = extra[p]
            p += 1
            size |= (b & 0x7F) << sh
            sh += 7
            if not b & 0x80:
                break
        q = p
        sh = 0
        while q < len(extra):
            b = extra[q]
            q += 1
            typ |= (b & 0x7F) << sh
            sh += 7
            if not b & 0x80:
                break
        if typ == 1:
            return True
        if size <= 0:
            break
        p += size
    return False


def _7z(data: bytes, res: dict) -> None:
    """7-Zip: cifratura AES (id del codec 06F10701) se compare negli header; i nomi in genere sono compressi."""
    res["listed"] = False
    try:
        off, size = struct.unpack("<QQ", data[12:28])
        hdr = data[32 + off:32 + off + size]
    except struct.error:
        hdr = data[-4096:]
    res["encrypted"] = b"\x06\xf1\x07\x01" in hdr or b"\x06\xf1\x07\x01" in data[:4096]
    res["aes"] = res["encrypted"]


def _iso(name: str, data: bytes, budget: _Budget, depth: int, res: dict) -> None:
    """ISO 9660: elenco dei file (e analisi di quelli piccoli: il classico .lnk dentro un .iso)."""
    sector = 2048
    pvd = data[16 * sector:17 * sector]
    root = pvd[156:156 + 34]
    entries = []

    def walk(lba: int, size: int, prefix: str, level: int):
        if level > 4:
            return
        buf = data[lba * sector:lba * sector + size]
        p = 0
        while p < len(buf):
            ln = buf[p]
            if ln == 0:
                p = (p // sector + 1) * sector
                continue
            rec = buf[p:p + ln]
            p += ln
            if len(rec) < 34:
                continue
            elba, esize = struct.unpack("<I", rec[2:6])[0], struct.unpack("<I", rec[10:14])[0]
            flags, nlen = rec[25], rec[32]
            nm = rec[33:33 + nlen]
            if nm in (b"\x00", b"\x01"):
                continue
            nm = nm.decode("latin-1").split(";")[0]
            if flags & 0x02:
                walk(elba, esize, prefix + nm + "/", level + 1)
            elif budget.take(min(esize, MAX_INNER)):
                blob = data[elba * sector:elba * sector + esize] if esize <= MAX_INNER else None
                entries.append(_entry(prefix + nm, blob, budget, depth, False, esize))
    walk(struct.unpack("<I", root[2:6])[0], struct.unpack("<I", root[10:14])[0], "", 0)
    res["entries"] = _flatten(entries)


# ====================================================================== supporto
def _passwords(text: str) -> list[str]:
    out = []
    for m in (m for rx in PASSWORD_RE for m in rx.finditer(text or "")):
        p = m.group(1).strip(".,;:!?\"'»”)(")
        if len(p) >= 3 and p.lower() not in ("the", "and", "per", "your", "il", "la", "del", "della", "di", "is", "ist",
                                             "est", "es", "che", "you", "sono", "deve", "must", "dimenticata", "forgot",
                                             "reset", "expired", "scaduta", "scade", "expires", "change", "cambia"):
            out.append(p)
    return list(dict.fromkeys(out))[:10]


def _data_images(html: str):
    import base64
    for m in re.finditer(r"data:image/(png|jpe?g|gif|bmp|webp);base64,([A-Za-z0-9+/=\s]{200,})", html or "", re.I):
        try:
            yield m.group(1).lower(), base64.b64decode(re.sub(r"\s+", "", m.group(2)))
        except Exception:  # noqa: BLE001
            continue


# ====================================================================== indicatori
def _findings(atts, items: list[dict], out: dict) -> list[dict]:
    f = []
    cat = "Allegati"
    for a, it in zip(atts, items):
        name = a.filename
        notes = " ".join(a.notes)
        fam = it["family"]
        # tipo reale diverso dall'estensione (quando la verifica di base non l'ha già segnalato)
        if not it["ext_ok"] and "in realtà" not in notes and "dichiarato" not in notes:
            pts = 4 if fam in EXECUTABLE else 3 if fam in ARCHIVES | {"html", "svg", "iso", "vhd"} else 1
            f.append(finding(pts, cat, tr("{a}: l'estensione non corrisponde al contenuto", a=name),
                             tr("estensione {a}, ma il file è {b}", a=it["ext"] or "—", b=it["real_type"]), "attachment"))
        f += _office_findings(name, it, notes)
        f += _pdf_findings(name, it.get("pdf"), notes)
        h = it.get("html")
        if h:
            if h.get("smuggling"):
                f.append(finding(3, cat, tr("{a}: HTML smuggling (costruisce un file dentro il browser)", a=name),
                                 ", ".join(h["smuggling_markers"]), "attachment"))
            if h.get("password_field"):
                f.append(finding(2, cat, tr("{a}: pagina HTML con campo password (finto login)", a=name), "", "attachment"))
            elif h.get("redirect") and h.get("urls"):
                f.append(finding(1, cat, tr("{a}: pagina HTML che rimanda a un sito esterno", a=name), h["urls"][0][:200], "attachment"))
        s = it.get("script")
        if s and s.get("keywords"):
            f.append(finding(2, cat, tr("{a}: script con comandi di download o esecuzione", a=name), ", ".join(s["keywords"][:8]), "attachment"))
        ln = it.get("lnk")
        if ln and (ln.get("suspicious") or ln.get("arguments")):
            f.append(finding(1, cat, tr("{a}: il collegamento avvia un comando", a=name),
                             (ln.get("target", "") + " " + ln.get("arguments", "")).strip()[:300], "attachment"))
        on = it.get("onenote")
        if on and on.get("embedded_files"):
            f.append(finding(3, cat, tr("{a}: OneNote con file incorporati", a=name),
                             tr("{a} file incorporati (tecnica usata per distribuire malware)", a=on["embedded_files"]), "attachment"))
        ar = it.get("archive")
        if ar:
            f += _archive_findings(name, ar, notes)
    from .links import URLISH
    for q in out.get("qr", []):
        if not URLISH.search(q["data"]):
            f.append(finding(0, "Contenuto", tr("Codice QR ({a})", a=q["where"][:60]), q["data"][:200], "qr"))
            continue
        f.append(finding(3, "Contenuto", tr("Codice QR con un indirizzo ({a})", a=q["where"][:60]),
                         tr("{a} · i link nei QR code sfuggono ai filtri e si aprono sul telefono", a=q["data"][:200]), "qr"))
    return f


def _office_findings(name: str, it: dict, notes: str) -> list[dict]:
    f, cat = [], "Allegati"
    m = it.get("macros") or {}
    has_basic = "macro VBA" in notes
    if (m.get("vba") or m.get("xlm")) and not has_basic:
        kind = "XLM (Excel 4.0)" if m.get("xlm") and not m.get("vba") else "VBA"
        f.append(finding(3, cat, tr("{a}: contiene macro {b}", a=name, b=kind),
                         tr("{a} moduli", a=m.get("modules") or "?"), "attachment"))
    elif m.get("xlm") and m.get("vba"):
        f.append(finding(1, cat, tr("{a}: anche macro XLM (Excel 4.0), più difficili da rilevare", a=name), "", "attachment"))
    if m.get("autoexec") and (m.get("suspicious") or m.get("iocs")):
        f.append(finding(3, cat, tr("{a}: macro che parte da sola ed esegue comandi sospetti", a=name),
                         tr("avvio: {a} · comandi: {b}", a=", ".join(m["autoexec"][:4]),
                            b=", ".join((m.get("suspicious") or [])[:6]) or "—"), "attachment"))
    elif m.get("autoexec"):
        f.append(finding(1, cat, tr("{a}: macro con avvio automatico", a=name), ", ".join(m["autoexec"][:4]), "attachment"))
    if m.get("iocs"):
        f.append(finding(1, cat, tr("{a}: indirizzi o file scritti nelle macro", a=name), ", ".join(m["iocs"][:6]), "attachment"))
    o = it.get("office") or {}
    if o.get("remote_template"):
        f.append(finding(4, cat, tr("{a}: carica un modello remoto (template injection)", a=name),
                         ", ".join(o["remote_template"][:3]), "attachment"))
    ext_obj = [x for x in o.get("external", []) if re.search(r"(?i)oleobject|mhtml|http", x)]
    if ext_obj:
        f.append(finding(4, cat, tr("{a}: oggetto esterno caricato all'apertura", a=name), "; ".join(ext_obj[:3]), "attachment"))
    if o.get("dde"):
        f.append(finding(3, cat, tr("{a}: campo DDE (esegue comandi senza macro)", a=name), o["dde"][0], "attachment"))
    if o.get("equation_editor"):
        f.append(finding(4, cat, tr("{a}: oggetto Equation Editor (exploit noto di Office)", a=name),
                         "CVE-2017-11882 / CVE-2018-0802", "attachment"))
    elif o.get("embedded"):
        f.append(finding(1, cat, tr("{a}: oggetti OLE incorporati", a=name), tr("{a} oggetti", a=o["embedded"]), "attachment"))
    if o.get("activex"):
        f.append(finding(1, cat, tr("{a}: controlli ActiveX", a=name), tr("{a} controlli", a=o["activex"]), "attachment"))
    return f


def _pdf_findings(name: str, p: dict | None, notes: str) -> list[dict]:
    if not p:
        return []
    f, cat = [], "Allegati"
    k = p.get("keys", {})
    if p.get("obfuscated"):
        f.append(finding(3, cat, tr("{a}: PDF con nomi offuscati per nascondere azioni o JavaScript", a=name),
                         ", ".join(p["obfuscated"][:5]), "attachment"))
    if p.get("js_in_streams") and "PDF con JavaScript" not in notes:
        f.append(finding(3, cat, tr("{a}: JavaScript nascosto negli stream compressi del PDF", a=name),
                         "; ".join(p.get("js_snippets") or [])[:200], "attachment"))
    if (k.get("/AA") or k.get("/OpenAction")) and (k.get("/JavaScript") or k.get("/JS") or p.get("js_in_streams")):
        f.append(finding(2, cat, tr("{a}: il JavaScript del PDF parte all'apertura", a=name), "/OpenAction · /AA", "attachment"))
    if k.get("/SubmitForm") or k.get("/ImportData"):
        f.append(finding(1, cat, tr("{a}: PDF che invia i dati di un modulo a un server", a=name), "/SubmitForm", "attachment"))
    if k.get("/GoToE") or k.get("/GoToR") or k.get("/RichMedia"):
        f.append(finding(1, cat, tr("{a}: PDF con azioni verso file esterni o contenuti multimediali", a=name),
                         ", ".join(x for x in ("/GoToE", "/GoToR", "/RichMedia") if k.get(x)), "attachment"))
    if p.get("uris") and p.get("pages", 0) <= 2 and len(p["uris"]) <= 3:
        f.append(finding(1, cat, tr("{a}: PDF di una pagina che serve solo a far cliccare un link", a=name),
                         p["uris"][0][:200], "attachment"))
    return f


def _archive_findings(name: str, ar: dict, notes: str) -> list[dict]:
    f, cat = [], "Allegati"
    ents = ar.get("entries", [])
    if ar.get("encrypted") and "password" not in notes:
        f.append(finding(3, cat, tr("{a}: archivio protetto da password ({b})", a=name, b=ar["format"].upper()),
                         tr("l'antivirus non può controllarne il contenuto"), "attachment"))
    if ar.get("password"):
        f.append(finding(1, cat, tr("{a}: la password dell'archivio è scritta nell'email", a=name),
                         tr("password «{a}»: il contenuto è stato aperto e analizzato", a=ar["password"]), "attachment"))
    deep_bad = [e for e in ents if e.get("depth", 1) >= 2 and (e.get("dangerous_name") or e.get("family") in EXECUTABLE)]
    if deep_bad:
        f.append(finding(4, cat, tr("{a}: file pericolosi dentro un archivio annidato", a=name),
                         ", ".join(e["path"] for e in deep_bad[:4]), "attachment"))
    top_bad = [e for e in ents if e.get("depth", 1) == 1 and e.get("dangerous_name")]
    if top_bad and "file pericolosi" not in notes:
        f.append(finding(4 if any(DANGER_NAME.search(e["path"]) and not re.search(r"(?i)\.(html?|svg|docm|xlsm|pptm|dotm|xlam)$", e["path"])
                                  for e in top_bad) else 3, cat,
                         tr("{a}: contiene file pericolosi ({b})", a=name, b=ar["format"].upper()),
                         ", ".join(e["path"] for e in top_bad[:4]), "attachment"))
    top_exec = [e for e in ents if e.get("depth", 1) == 1 and e.get("family") in EXECUTABLE and not e.get("dangerous_name")]
    if top_exec:
        f.append(finding(4, cat, tr("{a}: l'archivio contiene un eseguibile con un nome innocuo", a=name),
                         ", ".join(f"{e['path']} ({e.get('type', '')})" for e in top_exec[:3]), "attachment"))
    hidden_bad = [e for e in ents if e.get("encrypted") and e.get("dangerous_name") and "file pericolosi" not in notes]
    if hidden_bad and not deep_bad:
        f.append(finding(2, cat, tr("{a}: file eseguibili cifrati nell'archivio", a=name),
                         ", ".join(e["path"] for e in hidden_bad[:4]), "attachment"))
    if ar.get("nested"):
        f.append(finding(1, cat, tr("{a}: archivio dentro un archivio", a=name),
                         tr("{a} livelli: tecnica per eludere i controlli", a=max(e.get("depth", 1) for e in ents)), "attachment"))
    for e in ents:
        sub = e.get("archive") or {}
        if sub.get("encrypted") and e.get("depth", 1) >= 1:
            f.append(finding(2, cat, tr("{a}: archivio interno protetto da password", a=name), e["path"], "attachment"))
            break
    inner_macro = [e for e in ents if (e.get("macros") or {}).get("vba") or (e.get("macros") or {}).get("xlm")]
    if inner_macro:
        f.append(finding(3, cat, tr("{a}: documento con macro dentro l'archivio", a=name),
                         ", ".join(e["path"] for e in inner_macro[:3]), "attachment"))
    inner_script = [e for e in ents if (e.get("script") or {}).get("keywords") or (e.get("lnk") or {}).get("suspicious")]
    if inner_script:
        e = inner_script[0]
        kw = (e.get("script") or {}).get("keywords") or (e.get("lnk") or {}).get("suspicious") or []
        f.append(finding(3, cat, tr("{a}: script o collegamento nell'archivio che scarica o esegue comandi", a=name),
                         f"{e['path']}: " + ", ".join(kw[:6]), "attachment"))
    inner_pdf_js = [e for e in ents if (e.get("pdf") or {}).get("keys", {}).get("/JavaScript") or (e.get("pdf") or {}).get("js_in_streams")]
    if inner_pdf_js:
        f.append(finding(3, cat, tr("{a}: PDF con JavaScript dentro l'archivio", a=name),
                         ", ".join(e["path"] for e in inner_pdf_js[:3]), "attachment"))
    return f
