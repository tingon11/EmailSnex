# EmailSnex — finestra "Informazioni e licenze".  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Informazioni sul programma, licenza e attribuzioni obbligatorie dei dati di terze parti.

    about.show(root, fonts)

I testi completi stanno in LICENSE, NOTICE e THIRD_PARTY_NOTICES.md nella
cartella principale del progetto; qui ci sono le attribuzioni che le licenze
chiedono di mostrare all'utente (in particolare DB-IP, CC BY 4.0).
"""
from __future__ import annotations

import os
import tkinter as tk
import webbrowser

import customtkinter as ctk

from .. import __version__
from ..i18n import tr
from ..paths import BUNDLE_DIR
from . import frameless, theme
from .widgets import button, caption, rule, window_buttons

APP_NAME = "EmailSnex"
AUTHOR = "Andrea Cumini"
CONTACT = "andrea@osintinfo.net  ·  www.osintinfo.net"
LICENSE_NAME = "GNU GPL v3 (GPL-3.0-or-later)"

# cartella principale del progetto (quella con LICENSE): .../MailSnex/mailsnex/gui -> .../MailSnex (cartella MailSnex, programma EmailSnex)
_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_CANDIDATES = [os.path.normpath(os.path.join(_HERE, *[".."] * n)) for n in (2, 3)] + [BUNDLE_DIR]

# (titolo, testo, link): attribuzioni da mostrare nel programma
ATTRIBUTIONS = [
    ("DB-IP", "IP Geolocation by DB-IP  ·  DB-IP City Lite / ASN Lite, CC BY 4.0",
     "https://db-ip.com"),
    ("Natural Earth", "Made with Natural Earth  ·  public domain",
     "https://www.naturalearthdata.com"),
    ("Public Suffix List", "MPL-2.0  ·  Mozilla Foundation", "https://publicsuffix.org"),
    ("CustomTkinter", "MIT  ·  © 2023 Tom Schimansky",
     "https://github.com/TomSchimansky/CustomTkinter"),
    ("Pillow", "MIT-CMU (HPND)  ·  © Secret Labs AB, Fredrik Lundh, Jeffrey A. Clark",
     "https://python-pillow.org"),
    ("dnspython", "ISC  ·  © Dnspython Contributors", "https://www.dnspython.org"),
    ("extract-msg", "GPL-3.0  ·  Outlook .msg  ·  © TeamMsgExtractor", "https://github.com/TeamMsgExtractor/msg-extractor"),
    ("olefile · oletools", "BSD-2-Clause  ·  © Philippe Lagadec", "https://github.com/decalage2/oletools"),
    ("pcodedmp", "GPL-3.0  ·  © Vesselin Bontchev", "https://github.com/bontchev/pcodedmp"),
    ("cryptography", "Apache-2.0 / BSD-3-Clause  ·  © The Python Cryptographic Authority", "https://cryptography.io"),
    ("zxing-cpp", "Apache-2.0  ·  © ZXing authors, Axel Waggershauser", "https://github.com/zxing-cpp/zxing-cpp"),
    ("certifi", "MPL-2.0  ·  © Kenneth Reitz", "https://github.com/certifi/python-certifi"),
    ("URLhaus · abuse.ch", "CC0  ·  urlhaus-filter", "https://urlhaus.abuse.ch"),
    ("StevenBlack hosts", "MIT  ·  © Steven Black", "https://github.com/StevenBlack/hosts"),
    ("Spamhaus ASN-DROP", "Spamhaus DROP terms", "https://www.spamhaus.org/drop/"),
    ("Tor Project", "Tor exit list", "https://check.torproject.org"),
    ("Python · Tcl/Tk", "PSF License  ·  Tcl/Tk license", "https://www.python.org"),
    ("Panchang", "logo font  ·  Indian Type Foundry / Fontshare (not included)",
     "https://www.fontshare.com/fonts/panchang"),
]


def project_file(name: str) -> str | None:
    """Percorso di LICENSE / NOTICE / THIRD_PARTY_NOTICES.md, se c'è."""
    for root in ROOT_CANDIDATES:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            return path
    return None


def _open(target: str) -> None:
    """Apre un link nel browser o un file con il programma predefinito."""
    try:
        if target.startswith("http"):
            webbrowser.open(target)
        elif hasattr(os, "startfile"):
            os.startfile(target)  # type: ignore[attr-defined]
        else:
            webbrowser.open("file://" + target)
    except OSError:
        pass


def _link(parent, text: str, url: str, fonts: theme.Fonts) -> ctk.CTkLabel:
    lab = ctk.CTkLabel(parent, text=text, font=fonts.small, text_color=theme.ACCENT, anchor="w", cursor="hand2",
                       height=18)
    lab.bind("<Button-1>", lambda _e: _open(url))
    return lab


def show(root, fonts: theme.Fonts) -> ctk.CTkToplevel:
    """Finestra nel tema del programma, con la stessa intestazione senza cornice delle finestre staccate
    (Mappa, Grafo) e del Manuale: logo, titolo trascinabile, riduci / massimizza / chiudi."""
    old = getattr(root, "_about_win", None)
    if old is not None and old.winfo_exists():       # una sola: quella già aperta torna davanti
        old.deiconify()
        old.lift()
        old.focus_force()
        return old
    win = ctk.CTkToplevel(root, fg_color=theme.BG)
    root._about_win = win
    win.title(f"{APP_NAME} · " + tr("Informazioni e licenze"))
    try:
        if getattr(root, "_emailsnex_icon", None) is not None:
            win.iconphoto(False, root._emailsnex_icon)
    except tk.TclError:
        pass

    def close() -> None:
        win.destroy()

    bar = ctk.CTkFrame(win, fg_color=theme.BG, corner_radius=0, height=34)
    bar.pack(side="top", fill="x", padx=1, pady=(1, 0))
    bar.pack_propagate(False)
    logo = theme.logo(12)
    brand = (ctk.CTkLabel(bar, text="", image=logo) if logo is not None else
             ctk.CTkLabel(bar, text=APP_NAME.upper(), font=(theme.mono_font(), 12, "bold")))
    brand.pack(side="left", padx=(12, 0))
    label = ctk.CTkLabel(bar, text="   ·   " + tr("Informazioni e licenze"), font=fonts.bold, text_color=theme.TEXT_SOFT)
    label.pack(side="left")
    window_buttons(win, bar, close).pack(side="right")
    for x in (bar, brand, label):
        frameless.enable_drag(win, x)
    box = ctk.CTkFrame(win, fg_color=theme.PANEL, border_width=1, border_color=theme.BORDER, corner_radius=0)
    box.pack(fill="both", expand=True, padx=1, pady=(0, 1))

    ctk.CTkLabel(box, text=f"{APP_NAME}  v{__version__}", font=fonts.page, text_color=theme.TEXT,
                 anchor="w").pack(fill="x", padx=18, pady=(16, 2))
    ctk.CTkLabel(box, text=f"© 2026 {AUTHOR}  ·  {CONTACT}", font=fonts.small, text_color=theme.TEXT_SOFT,
                 anchor="w").pack(fill="x", padx=18)
    ctk.CTkLabel(box, text=tr("Software libero, licenza") + f" {LICENSE_NAME}. "
                 + tr("Senza alcuna garanzia."), font=fonts.small, text_color=theme.TEXT_DIM,
                 anchor="w", justify="left", wraplength=520).pack(fill="x", padx=18, pady=(2, 2))
    ctk.CTkLabel(box, text=tr("Termini aggiuntivi (GPLv3, sezione 7): chi ridistribuisce il programma, modificato o no, "
                              "deve conservare il nome dell'autore e queste note; le versioni modificate vanno indicate "
                              "come tali. Testo completo in NOTICE."), font=fonts.small, text_color=theme.TEXT_DIM,
                 anchor="w", justify="left", wraplength=520).pack(fill="x", padx=18, pady=(0, 12))
    rule(box, True).pack(fill="x", padx=18)

    caption(box, tr("Dati e componenti di terze parti"), fonts).pack(fill="x", padx=18, pady=(12, 4))
    body = ctk.CTkScrollableFrame(box, fg_color="transparent", width=520, height=300)
    body.pack(fill="both", expand=True, padx=12)
    body.grid_columnconfigure(0, weight=1)
    for i, (name, text, url) in enumerate(ATTRIBUTIONS):
        ctk.CTkLabel(body, text=name, font=fonts.bold, text_color=theme.TEXT, anchor="w", height=20).grid(
            row=3 * i, column=0, sticky="ew", padx=6, pady=(6, 0))
        ctk.CTkLabel(body, text=text, font=fonts.small, text_color=theme.TEXT_SOFT, anchor="w", justify="left",
                     wraplength=500, height=18).grid(row=3 * i + 1, column=0, sticky="ew", padx=6)
        _link(body, url, url, fonts).grid(row=3 * i + 2, column=0, sticky="ew", padx=6)

    row = ctk.CTkFrame(box, fg_color="transparent")
    row.pack(fill="x", padx=18, pady=(12, 16))

    button(row, tr("Chiudi"), close, primary=True).pack(side="right")
    from . import welcome
    button(row, tr("Termini d'uso"), lambda: welcome.show_terms(root)).pack(side="left", padx=(0, 8))
    for name, label in (("THIRD_PARTY_NOTICES.md", tr("Tutte le licenze")), ("LICENSE", "LICENSE"), ("NOTICE", "NOTICE")):
        path = project_file(name)
        if path:
            button(row, label, lambda p=path: _open(p)).pack(side="left", padx=(0, 8))

    win.protocol("WM_DELETE_WINDOW", close)
    win.bind("<Escape>", lambda _e: close())
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    x = root.winfo_rootx() + (root.winfo_width() - w) // 2
    y = root.winfo_rooty() + (root.winfo_height() - h) // 4
    win.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 0)}")
    state = {"done": False}

    def bare(event=None) -> None:
        """Via la barra del titolo di Windows: va fatto quando la finestra e' davvero sullo schermo."""
        if event is not None and event.widget is not win:
            return
        if state["done"] or not getattr(root, "frameless", False):
            return
        if frameless.make_frameless(win, border_color=theme.BORDER):
            state["done"] = True

    def raise_(n: int = 0) -> None:
        """CTkToplevel su Windows nasconde e rimostra la finestra appena creata: la si porta davanti."""
        if not win.winfo_exists():
            return
        try:
            win.deiconify()
            win.update_idletasks()
            bare()
            win.lift()
            win.focus_force()
        except tk.TclError:
            return
        if n < 10 and not state["done"] and getattr(root, "frameless", False):
            win.after(150, lambda: raise_(n + 1))

    win.bind("<Map>", bare, add="+")
    win.after(60, raise_)
    return win
