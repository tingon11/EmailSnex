#!/usr/bin/env python3
# EmailSnex.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net> - www.osintinfo.net
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Crea EmailSnex.exe con PyInstaller, in una cartella (dist/EmailSnex/).

    python tools\\build_exe.py              # cartella dist\\EmailSnex\\ con EmailSnex.exe e le risorse (+ zip x64)
    python tools\\build_exe.py --console    # exe con la finestra della console (per vedere gli errori)

Serve PyInstaller nello stesso ambiente Python della GUI:  pip install pyinstaller

Compilazione "in cartella" (onedir), senza UPX, con le informazioni di versione Windows e l'icona: sono le
scelte che riducono i falsi positivi degli antivirus (come per PCSnex e DroidSnex).

Accanto allo zip (EmailSnex-<ver>-x64.zip) scrive EmailSnex-<ver>-x64.zip.sha256 (impronta SHA-256 per
verificare il download) e release-notes-<ver>.md, con le novita' prese dalla sezione piu' recente di CHANGELOG.md.

Cosa resta FUORI: database DB-IP, mappa 1:10m, liste di reputazione e range cloud (si scaricano dal tab
Config), config.json con le chiavi API, captures/ e le email analizzate (dati personali).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRIVATE = ("config.json", "captures", "data", "tools", "GARBAGE")
EXCLUDES = ["unittest", "pydoc", "doctest", "test", "tests", "lib2to3", "xmlrpc", "pdb", "cProfile", "profile",
            "tkinter.test", "distutils", "setuptools", "pip", "numpy", "matplotlib", "scipy", "pandas"]


def say(msg: str) -> None:
    print(f"[build] {msg}", flush=True)


def version() -> str:
    sys.path.insert(0, ROOT)
    try:
        from mailsnex import __version__
        return __version__
    except Exception:  # noqa: BLE001
        return "dev"


def version_tuple(v: str) -> tuple[int, int, int, int]:
    nums = []
    for part in v.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple((nums + [0, 0, 0, 0])[:4])  # type: ignore[return-value]


def write_version_info(path: str, ver: str) -> None:
    t = version_tuple(ver)
    txt = f"""# -*- coding: utf-8 -*-
VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'EmailSnex'),
      StringStruct('FileDescription', 'EmailSnex - analisi forense delle email'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'EmailSnex'),
      StringStruct('LegalCopyright', 'Copyright (c) 2026 Andrea Cumini - GPL-3.0-or-later'),
      StringStruct('OriginalFilename', 'EmailSnex.exe'),
      StringStruct('ProductName', 'EmailSnex'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(txt)


def build_exe(console: bool) -> str:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        sys.exit("PyInstaller non installato:  pip install pyinstaller")
    sep = ";" if os.name == "nt" else ":"
    ver = version()
    build_dir = os.path.join(ROOT, "build")
    os.makedirs(build_dir, exist_ok=True)
    vinfo = os.path.join(build_dir, "version_info.txt")
    write_version_info(vinfo, ver)
    datas = [(os.path.join(ROOT, "mailsnex", "gui", "assets"), os.path.join("mailsnex", "gui", "assets"))]
    for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "TERMS.md", "CHANGELOG.md", "README.md"):
        p = os.path.join(ROOT, name)
        if os.path.isfile(p):
            datas.append((p, "."))
    for d in ("LICENSES", "docs"):
        p = os.path.join(ROOT, d)
        if os.path.isdir(p):
            datas.append((p, d))
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--name", "EmailSnex", "--noupx",
           "--icon", os.path.join(ROOT, "mailsnex", "gui", "assets", "emailsnex.ico"),
           "--distpath", os.path.join(ROOT, "dist"), "--workpath", build_dir, "--specpath", build_dir,
           "--collect-all", "customtkinter",
           "--hidden-import", "PIL.ImageTk", "--hidden-import", "PIL._tkinter_finder", "--hidden-import", "PIL.ImageGrab",
           "--hidden-import", "tkinter.ttk", "--hidden-import", "tkinter.filedialog"]
    if os.name == "nt":
        cmd += ["--version-file", vinfo]
    for m in EXCLUDES:
        cmd += ["--exclude-module", m]
    if not console:
        cmd.append("--windowed")
    for src, dst in datas:
        cmd += ["--add-data", f"{src}{sep}{dst}"]
    cmd.append(os.path.join(ROOT, "gui.py"))
    say(" ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)
    folder = os.path.join(ROOT, "dist", "EmailSnex")
    exe = os.path.join(folder, "EmailSnex" + (".exe" if os.name == "nt" else ""))
    if not os.path.isfile(exe):
        sys.exit("PyInstaller non ha prodotto l'eseguibile (vedi i messaggi sopra)")
    for name in PRIVATE:                             # mai dati personali o file scaricati nella release
        if os.path.exists(os.path.join(folder, name)):
            sys.exit(f"dist/EmailSnex/{name} non deve stare nella release: toglilo e rilancia")
    arch = "x64" if sys.maxsize > 2 ** 32 else "x86"
    archive = shutil.make_archive(os.path.join(ROOT, "dist", f"EmailSnex-{ver}-{arch}"), "zip",
                                  root_dir=os.path.join(ROOT, "dist"), base_dir="EmailSnex")
    sha = sha256_file(archive)
    with open(archive + ".sha256", "w", encoding="ascii", newline="\n") as f:
        f.write(f"{sha}  {os.path.basename(archive)}\n")
    notes = os.path.join(ROOT, "dist", f"release-notes-{ver}.md")
    with open(notes, "w", encoding="utf-8", newline="\n") as f:
        f.write(release_notes(ver, os.path.basename(archive), sha))
    say(f"fatto: {folder}  ·  zip: {os.path.basename(archive)}  ·  SHA-256 {sha}  ·  {os.path.basename(notes)}")
    return exe


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def changelog_section(ver: str) -> tuple[str, str]:
    """(introduzione, novita') della sezione "## <ver>" di CHANGELOG.md."""
    try:
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return "", "- Maintenance release."
    m = re.search(rf"^## {re.escape(ver)}[ \t]*$(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not m:
        return "", "- Maintenance release."
    lines = m.group(1).strip().splitlines()
    intro = lines[0].strip() if lines and not lines[0].startswith(("-", "#")) else ""
    rest = "\n".join(lines[1:] if intro else lines).strip()
    return intro, rest or "- Maintenance release."


def release_notes(ver: str, zip_name: str, sha: str) -> str:
    intro, changes = changelog_section(ver)
    return f"""# EmailSnex {ver}

{intro}

{changes}

## Download
- `{zip_name}`: unzip it anywhere and run `EmailSnex\\EmailSnex.exe` (Windows 10/11, 64 bit). The manual, the
  licences and the terms of use are included.
- `{zip_name}.sha256`: SHA-256 fingerprint of the zip. Check the download before opening it, in PowerShell:

  ```
  Get-FileHash .\\{zip_name} -Algorithm SHA256
  ```

  The hash must be `{sha}`.

On first launch accept the terms of use, then open the Config tab to download, if you want, the city/ASN
databases, the detailed map and the reputation lists, and to enter the free API keys of the online services.
Open an email file (.eml, .msg, .emlx, .mbox, .zip) or paste its headers. The 📖 Manual button explains
everything step by step.

The executable is not signed with a code-signing certificate, so Windows SmartScreen may show a warning the
first time (*More info* → *Run anyway*), and some antivirus tools may flag it by mistake.

## Note
EmailSnex is free software (GNU GPL v3 or later, with the additional attribution terms in NOTICE), provided
without any warranty. Analyse only emails you are authorised to examine.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="EmailSnex: eseguibile Windows in cartella")
    ap.add_argument("--console", action="store_true", help="exe con console (utile per vedere gli errori)")
    build_exe(ap.parse_args().console)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
