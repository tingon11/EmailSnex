# EmailSnex — interfaccia grafica.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Finestra principale di EmailSnex, con la stessa impostazione di PCSnex / DroidSnex (stile AndrOsint).

Intestazione (logo, email aperta, verdetto) che fa da barra del titolo, colonna dei comandi a sinistra,
al centro i contatori e le schede (Config, Riepilogo, Indicatori, Percorso, Mappa, Grafo,
Autenticazione, Header, Link, Allegati, Servizi, DNS), a destra Dettagli e Log, piede con lo stato.

    python gui.py                 # apri un'email con il pulsante (o Ctrl+O)
    python gui.py email.eml       # la apre subito
"""
from __future__ import annotations

import argparse
import os
import queue
import re
import threading
import time
import tkinter as tk
import traceback
import webbrowser
from tkinter import filedialog, ttk

import customtkinter as ctk

from .. import __version__, intel, risk, terms, updates
from ..analyzer import build_analyzer
from ..context import Context
from ..domains import PSL_FILE, PSL_URL
from ..geo import DBIP_ASN_FILE, DBIP_ASN_URL, DBIP_FILE, download_dbip
from ..i18n import LANGUAGES, language, set_language, tr, tr_parts
from ..ipinfo import download_cloud
from ..loader import FILETYPES, LoadError, from_text, load, mbox_entries
from ..paths import CAPTURES_DIR, CONFIG_FILE, DATA_DIR, find_data
from ..received import fmt_delay
from ..reputation import PartialDownload
from ..reputation import download as download_reputation
from ..settings import Settings
from ..vector import VectorMap, download_10m, load_async
from . import about, frameless, mailgraph, theme, welcome
from .graphview import GraphView
from .mailmap import ROLE, MailMap
from .widgets import Card, StatCard, Table, TabBar, button, caption, rule, window_buttons

APP_NAME = "EmailSnex"
CREDITS = "Andrea Cumini - andrea@osintinfo.net - www.osintinfo.net"
DEFAULT_SIZE = "1380x840"
MIN_SIZE = (1120, 680)
SIDE_WIDTH = 228
DETAILS_WIDTH = 300
VECTOR_50M = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "vector-50m.json.gz")
VECTOR_10M = "vector-10m.json.gz"
TABS = (("config", "Config"), ("summary", "Riepilogo"), ("indicators", "Indicatori"), ("route", "Percorso"),
        ("map", "Mappa"), ("graph", "Grafo"), ("auth", "Autenticazione"), ("headers", "Header"), ("links", "Link"),
        ("attachments", "Allegati"), ("deep", "Approfondimento"), ("intel", "Servizi"), ("dns", "DNS"))
WIDE_PAGES = ("config", "summary", "auth", "dns", "deep")      # senza la colonna Dettagli / Log
FLOAT_PAGES = ("map", "graph")
RESULT_COLOR = {"pass": theme.OK, "fail": theme.ERR, "softfail": theme.WARN, "neutral": theme.WARN, "none": theme.TEXT_DIM,
                "permerror": theme.ERR, "temperror": theme.WARN, "—": theme.TEXT_DIM, "policy": theme.WARN}
VERDICT_COLOR = {"malicious": theme.ERR, "suspicious": theme.WARN, "clean": theme.OK, "unknown": theme.TEXT_DIM,
                 "error": theme.TEXT_FAINT}
VERDICT_TEXT = {"malicious": "malevolo", "suspicious": "sospetto", "clean": "pulito", "unknown": "sconosciuto",
                "error": "errore"}


def _describe_error(e: Exception) -> str:
    import urllib.error
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code} {e.reason} · {e.url}"
    if isinstance(e, urllib.error.URLError):
        return f"{tr('rete')}: {e.reason}"
    return f"{type(e).__name__}: {e}" if not str(e) else str(e)


def _kv(label: str, value) -> str:
    return f"{label:<14}{value}"


def _open_target(target: str) -> None:
    try:
        if target.startswith(("http://", "https://")):
            webbrowser.open(target)
        elif hasattr(os, "startfile"):
            os.startfile(target)  # type: ignore[attr-defined]
        else:
            webbrowser.open("file://" + target)
    except OSError:
        pass


# ====================================================================== testo formattato
class RichText(ctk.CTkTextbox):
    """Pagina di testo in sola lettura con titoli, coppie chiave/valore e colori (Riepilogo,
    Autenticazione, DNS). I link si aprono con un clic."""

    def __init__(self, master, fonts: theme.Fonts, **kw):
        super().__init__(master, font=fonts.body, wrap="word", fg_color=theme.PANEL, **kw)
        t = self._textbox
        mono = (theme.mono_font(), 11)
        t.tag_configure("h", font=(theme.mono_font(), 10, "bold"), foreground=theme.ACCENT, spacing1=14, spacing3=4)
        t.tag_configure("big", font=(theme.ui_font(), 17, "bold"), foreground=theme.TEXT, spacing3=2)
        t.tag_configure("k", font=(theme.mono_font(), 10), foreground=theme.TEXT_DIM)
        t.tag_configure("v", font=(theme.ui_font(), 11), foreground=theme.TEXT)
        t.tag_configure("m", font=mono, foreground=theme.TEXT_SOFT)
        t.tag_configure("dim", foreground=theme.TEXT_DIM)
        t.tag_configure("soft", foreground=theme.TEXT_SOFT)
        for name, col in (("ok", theme.OK), ("warn", theme.WARN), ("err", theme.ERR), ("acc", theme.ACCENT)):
            t.tag_configure(name, foreground=col)
        for i, col in enumerate(risk.COLORS):
            t.tag_configure(f"r{i}", foreground=col)
        t.tag_configure("link", foreground=theme.ACCENT, underline=True)
        t.tag_configure("hang", lmargin1=0, lmargin2=48)        # righe lunghe: vanno a capo rientrate
        t.tag_configure("hangkv", lmargin1=0, lmargin2=128)
        t.tag_bind("link", "<Enter>", lambda _e: t.configure(cursor="hand2"))
        t.tag_bind("link", "<Leave>", lambda _e: t.configure(cursor=""))
        t.tag_bind("link", "<Button-1>", self._click)
        self._links: dict[str, str] = {}
        self.configure(state="disabled")

    def _click(self, e) -> None:
        idx = self._textbox.index(f"@{e.x},{e.y}")
        for tag in self._textbox.tag_names(idx):
            if tag in self._links:
                _open_target(self._links[tag])

    def clear(self) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self._links.clear()

    def done(self) -> None:
        self.configure(state="disabled")

    def put(self, text: str, *tags: str) -> None:
        self._textbox.insert("end", text, tags)

    def h(self, text: str) -> None:
        self.put(text.upper() + "\n", "h")

    def kv(self, key: str, value, *tags: str, width: int = 16) -> None:
        self.put(f"{key:<{width}}", "k", "hangkv")
        self.put(f"{value if value not in (None, '') else '—'}\n", *(tags or ("v",)), "hangkv")

    def line(self, text: str = "", *tags: str) -> None:
        self.put(text + "\n", *(tags or ("v",)))

    def link(self, text: str, url: str) -> None:
        tag = f"lnk{len(self._links)}"
        self._links[tag] = url
        self.put(text, "link", tag)


# ====================================================================== finestra principale
class App(ctk.CTk):
    def __init__(self, path: str | None = None) -> None:
        theme.apply()
        super().__init__()
        self.title(APP_NAME)
        self.settings = Settings.load(CONFIG_FILE)
        set_language(self.settings.language or "it")
        self.minsize(*MIN_SIZE)
        self.geometry(DEFAULT_SIZE)
        theme.set_icon(self)
        self.frameless = frameless.make_frameless(self, border_color=theme.BORDER)
        # all'avvio, prima di costruire l'interfaccia: scelta della lingua (se non è ancora stata scelta) e poi
        # termini d'uso / disclaimer (se non accettati o cambiati di versione). Rifiuto = il programma si chiude.
        need_lang = not self.settings.language
        if need_lang or self.settings.terms_accepted != terms.TERMS_VERSION:
            self.withdraw()
            welcome.run(self, self.settings, need_lang, on_accept=lambda: self._after_welcome(path),
                        on_reject=self.destroy)
            return
        self._init_rest(path)

    def _after_welcome(self, path: str | None) -> None:
        """Termini accettati: salva lingua e accettazione, mostra la finestra principale e completa l'avvio."""
        self.settings.save(CONFIG_FILE)
        set_language(self.settings.language or "it")
        self.deiconify()
        self._init_rest(path)

    def _init_rest(self, path: str | None) -> None:
        self.fonts = theme.Fonts()
        theme.style_tables(self)
        self.ui_queue: queue.Queue = queue.Queue()
        self.report_callback_exception = self._tk_exception
        self.busy = False
        self.ctx = Context(self.settings)
        self.analyzer = None
        self.report = None
        self.source = None
        self._log_lines: list[tuple[str, str]] = []
        self._jobs: set[str] = set()
        self._job_error: dict[str, str] = {}
        self._cancel: dict[str, bool] = {}
        self._floating: dict[str, bool] = {}
        self._float_bars: dict = {}
        self._intel_running = False
        self.vector: VectorMap | None = None
        self.tab = ""
        self._details_text = None
        self._load_vector()
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Control-o>", lambda _e: self._open_dialog())
        self.bind("<F5>", lambda _e: self._reanalyze())
        self.bind("<F1>", lambda _e: self._show_manual())
        self.after(100, self._tick)
        self.after(150, self._busy_tick)
        d = self.ctx.describe()
        self.log(f"EmailSnex v{__version__} · DB città: {os.path.basename(self.ctx.geo.path or '') or tr('assente')}"
                 f" · ASN: {os.path.basename(self.ctx.asn.path or '') or tr('assente')}")
        if not self.ctx.geo.available:
            self._hint(tr("Database delle città assente: la mappa resta vuota. Scaricalo nel tab Config (DB-IP, gratuito)."))
        _ = d
        if path:
            self.after(300, lambda: self._open_path(path))

    # ================================================================ costruzione
    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self._build_header()
        rule(self, True).grid(row=1, column=0, sticky="ew")
        body = ctk.CTkFrame(self, fg_color=theme.BG, corner_radius=0)
        body.grid(row=2, column=0, sticky="nsew")
        body.grid_columnconfigure(2, weight=1)
        body.grid_rowconfigure(0, weight=1)
        self._build_side(body)
        rule(body, False).grid(row=0, column=1, sticky="ns")
        main = ctk.CTkFrame(body, fg_color=theme.BG, corner_radius=0)
        main.grid(row=0, column=2, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(3, weight=1)

        head = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        head.grid(row=0, column=0, sticky="ew", padx=22, pady=(14, 0))
        ctk.CTkLabel(head, text="EMAILSNEX / ANALISI", anchor="w", font=self.fonts.caption,
                     text_color=theme.TEXT_FAINT, height=14).pack(anchor="w")
        self.page_title = ctk.CTkLabel(head, text=tr("Apri un'email da analizzare"), anchor="w", font=self.fonts.page,
                                       text_color=theme.TEXT)
        self.page_title.pack(anchor="w", fill="x")
        self.hint_label = ctk.CTkLabel(main, text="", font=self.fonts.small, text_color=theme.WARN, anchor="w",
                                       justify="left")
        self.hint_label.grid(row=1, column=0, sticky="ew", padx=22, pady=(6, 0))
        self.hint_label.grid_remove()

        stats = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        stats.grid(row=2, column=0, sticky="ew", padx=14, pady=(10, 0))
        self.c_risk = StatCard(stats, tr("Pericolosità"), self.fonts)
        self.c_auth = StatCard(stats, "SPF · DKIM · DMARC", self.fonts)
        self.c_hops = StatCard(stats, tr("Passaggi"), self.fonts)
        self.c_delay = StatCard(stats, tr("Tempo di consegna"), self.fonts)
        self.c_ind = StatCard(stats, tr("Indicatori"), self.fonts)
        self.c_items = StatCard(stats, tr("Link · allegati"), self.fonts)
        for c in (self.c_risk, self.c_auth, self.c_delay):
            c.value.configure(font=ctk.CTkFont(family=theme.mono_font(), size=15, weight="bold"))
        for c in (self.c_risk, self.c_auth, self.c_hops, self.c_delay, self.c_ind, self.c_items):
            c.set("—")
        for i, c in enumerate((self.c_risk, self.c_auth, self.c_hops, self.c_delay, self.c_ind, self.c_items)):
            c.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else theme.GAP, 0))
            stats.grid_columnconfigure(i, weight=2 if i in (0, 1) else 1, uniform=f"s{i in (0, 1)}")

        content = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        content.grid(row=3, column=0, sticky="nsew", padx=14, pady=(theme.GAP, 12))
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(2, weight=1)
        self._build_tabs(content)
        self._build_details(content)
        self._show_tab("summary")
        rule(self, True).grid(row=3, column=0, sticky="ew")
        self._build_footer()
        self._render_empty()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color=theme.BG, corner_radius=0, height=50)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_propagate(False)
        header.grid_columnconfigure(2, weight=1)
        header.grid_rowconfigure(0, weight=1)
        brand = ctk.CTkFrame(header, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="w", padx=(18, 0))
        logo = theme.logo(17)
        name = (ctk.CTkLabel(brand, text="", image=logo) if logo is not None else
                ctk.CTkLabel(brand, text=APP_NAME.upper(), font=(theme.mono_font(), 15, "bold")))
        name.pack(side="left")
        version = ctk.CTkLabel(brand, text=f"   v{__version__}", font=(theme.mono_font(), 10), text_color=theme.TEXT_DIM)
        version.pack(side="left", pady=(3, 0))
        subtitle = ctk.CTkLabel(brand, text="  ·  email forensics", font=(theme.mono_font(), 10),
                                text_color=theme.TEXT_FAINT)
        subtitle.pack(side="left", pady=(3, 0))
        chip = ctk.CTkFrame(header, fg_color=theme.PANEL, corner_radius=4, border_width=1, border_color=theme.BORDER,
                            height=32)
        chip.grid(row=0, column=1, sticky="w", padx=(20, 0))
        tag = ctk.CTkLabel(chip, text="EMAIL", font=self.fonts.caption, text_color=theme.TEXT_FAINT)
        tag.pack(side="left", padx=(10, 6), pady=2)
        self.file_label = ctk.CTkLabel(chip, text=tr("nessuna"), width=260, height=24, anchor="w", font=self.fonts.bold,
                                       text_color=theme.TEXT)
        self.file_label.pack(side="left", pady=3)
        ctk.CTkButton(chip, text="📂", width=28, height=24, corner_radius=4, fg_color="transparent",
                      hover_color=theme.HOVER, text_color=theme.TEXT_DIM, font=self.fonts.body,
                      command=self._open_dialog).pack(side="left", padx=(2, 4))
        spacer = ctk.CTkFrame(header, fg_color="transparent", height=1)
        spacer.grid(row=0, column=2, sticky="ew")
        right = ctk.CTkFrame(header, fg_color="transparent")
        right.grid(row=0, column=3, sticky="e", padx=(0, 12))
        button(right, "📖  " + tr("Manuale"), self._show_manual, height=28).pack(side="left", padx=(0, 18))
        self.mode_label = ctk.CTkLabel(right, text="", font=self.fonts.caption, text_color=theme.TEXT_DIM)
        self.mode_label.pack(side="left", padx=(0, 14))
        self.state_dot = ctk.CTkLabel(right, text="●", font=(theme.mono_font(), 12), text_color=theme.TEXT_FAINT)
        self.state_dot.pack(side="left", padx=(0, 6))
        self.state_label = ctk.CTkLabel(right, text=tr("Nessuna email"), font=self.fonts.bold, text_color=theme.TEXT_SOFT)
        self.state_label.pack(side="left")
        self._paint_mode()
        if self.frameless:
            window_buttons(self, header, self._on_close).grid(row=0, column=4, sticky="ne", padx=(4, 0))
            for w in (header, brand, name, version, subtitle, spacer, right, tag, self.mode_label, self.state_dot,
                      self.state_label):
                frameless.enable_drag(self, w)

    def _paint_mode(self) -> None:
        self.mode_label.configure(text="ONLINE · DNS" if self.settings.online else "OFFLINE")

    def _build_side(self, body) -> None:
        side = ctk.CTkFrame(body, fg_color=theme.PANEL, corner_radius=0, width=SIDE_WIDTH)
        side.grid(row=0, column=0, sticky="ns")
        side.grid_propagate(False)
        side.grid_columnconfigure(0, weight=1)
        r = 0

        def section(text, top=12):
            nonlocal r
            caption(side, tr(text), self.fonts).grid(row=r, column=0, sticky="ew", padx=20, pady=(top, 8))
            r += 1

        def place(widget, pady=3):
            nonlocal r
            widget.grid(row=r, column=0, sticky="ew", padx=14, pady=pady)
            r += 1

        section("Email")
        place(button(side, "📂  " + tr("Apri email…"), self._open_dialog, primary=True, height=38))
        place(button(side, "📋  " + tr("Incolla header…"), self._paste_dialog, height=34))
        self.btn_reanalyze = button(side, "↻  " + tr("Rianalizza"), self._reanalyze, height=34)
        place(self.btn_reanalyze)
        self.btn_mbox = button(side, "✉  " + tr("Altro messaggio dell'mbox"), self._choose_mbox_again, height=34)
        place(self.btn_mbox)
        self.btn_mbox.grid_remove()
        place(button(side, "⧉  " + tr("Confronta email…"), self._compare_dialog, height=34))
        section("Servizi esterni")
        self.btn_intel = button(side, "🌐  " + tr("Interroga servizi"), self._run_intel, height=34)
        place(self.btn_intel)
        self.intel_label = ctk.CTkLabel(side, text=self._keys_text(), font=self.fonts.small, text_color=theme.TEXT_DIM,
                                        justify="left", anchor="w", wraplength=SIDE_WIDTH - 36)
        place(self.intel_label, pady=(2, 2))
        section("Dati")
        # creano un report nuovo nella cartella degli export e lo aprono subito
        # crea il report HTML e il PDF nella cartella dei report e apre la cartella
        self.btn_pdf = button(side, "📄  " + tr("Crea report"), self._report)
        place(self.btn_pdf)
        place(button(side, tr("Esporta JSON"), self._export_json))
        place(button(side, tr("Esporta IOC (STIX · MISP)"), self._export_ioc))
        place(button(side, "💾  " + tr("Salva allegati…"), self._save_all_attachments))
        place(button(side, "📁  " + tr("Apri cartella degli export"), lambda: self._open_dir(CAPTURES_DIR)))
        section("Opzioni")
        self.sw_online = ctk.CTkSwitch(side, text=tr("Query DNS (online)"), font=self.fonts.body, command=self._toggle_online)
        if self.settings.online:
            self.sw_online.select()
        place(self.sw_online, pady=4)
        self.sw_auto = ctk.CTkSwitch(side, text=tr("Servizi esterni automatici"), font=self.fonts.body,
                                     command=self._toggle_auto)
        if self.settings.auto_intel:
            self.sw_auto.select()
        place(self.sw_auto, pady=4)
        section("Stato")
        box = ctk.CTkFrame(side, fg_color=theme.PANEL_2, corner_radius=4, border_width=1, border_color=theme.BORDER)
        place(box)
        box.grid_columnconfigure(2, weight=1)
        self.status_rows = {}
        keys = ("SPF", "DKIM", "DMARC", "ARC", "RISCHIO")
        for i, key in enumerate(keys):
            dot = ctk.CTkLabel(box, text="●", font=(theme.mono_font(), 11), text_color=theme.TEXT_FAINT, width=12, height=18)
            dot.grid(row=i, column=0, padx=(10, 6), pady=(8 if i == 0 else 2, 8 if i == len(keys) - 1 else 2))
            ctk.CTkLabel(box, text=key, font=self.fonts.caption, text_color=theme.TEXT_FAINT, width=52,
                         height=18, anchor="w").grid(row=i, column=1, sticky="w")
            val = ctk.CTkLabel(box, text="—", font=self.fonts.small, text_color=theme.TEXT_SOFT, anchor="w", height=18)
            val.grid(row=i, column=2, sticky="ew", padx=(0, 8))
            self.status_rows[key] = (dot, val)
        side.grid_rowconfigure(r, weight=1)
        r += 1
        ctk.CTkLabel(side, text=tr("solo lettura · niente viene aperto"), font=self.fonts.tiny,
                     text_color=theme.TEXT_FAINT).grid(row=r, column=0, sticky="w", padx=20, pady=12)

    def _keys_text(self) -> str:
        on = [name.split(" (")[0] for key, name, *_r in intel.API_SERVICES if (getattr(self.settings, key, "") or "").strip()]
        if on:
            return tr("con chiave: {k}", k=", ".join(on))
        return tr("solo servizi senza chiave · chiavi API gratuite in Config") if self.settings.intel_free else \
            tr("nessun servizio attivo · chiavi API gratuite in Config")

    # ---------------------------------------------------------------- schede
    def _build_tabs(self, parent) -> None:
        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.tabbar = TabBar(top, self.fonts, [(k, tr(t)) for k, t in TABS], self._show_tab)
        self.tabbar.pack(side="left", anchor="sw")
        rule(parent, True).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, theme.GAP))
        self.pages_box = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        self.pages_box.grid(row=2, column=0, sticky="nsew")
        self.pages_box.grid_columnconfigure(0, weight=1)
        self.pages_box.grid_rowconfigure(0, weight=1)
        self.pages: dict[str, ctk.CTkFrame] = {}
        self.tables: dict[str, ttk.Treeview] = {}
        self.rows: dict[str, dict[str, object]] = {}
        f = self.fonts

        # riepilogo, autenticazione, dns: testo formattato
        for key, title in (("summary", "Riepilogo"), ("auth", "Autenticazione · SPF · DKIM · DMARC · ARC"),
                           ("dns", "DNS dei domini e query eseguite"),
                           ("deep", "Analisi approfondita · allegati, firme, cronologia, imitazioni, link, HTML, reti")):
            card = Card(self.pages_box, tr(title), f)
            card.body.grid_columnconfigure(0, weight=1)
            card.body.grid_rowconfigure(0, weight=1)
            rt = RichText(card.body, f)
            rt.grid(row=0, column=0, sticky="nsew")
            setattr(self, f"rt_{key}", rt)
            self.pages[key] = card

        def table_page(key: str, title: str, cols, color=None, tags=None):
            card = Card(self.pages_box, tr(title), f)
            if color:
                card.head.winfo_children()[0].configure(fg_color=color)
            count = ctk.CTkLabel(card.head, text="", font=f.title, text_color=color or theme.TEXT_DIM)
            count.pack(side="left", padx=(8, 0))
            card.count = count
            card.body.grid_columnconfigure(0, weight=1)
            card.body.grid_rowconfigure(0, weight=1)
            t = Table(card.body, cols, tags=tags or {})
            t.grid(row=0, column=0, sticky="nsew")
            tree = t.tree
            tree.tag_configure("odd", background=theme.PANEL_2)
            for lvl, rc in enumerate(risk.COLORS):
                tree.tag_configure(f"risk{lvl}", foreground=rc)
            for name, col in (("ok", theme.OK), ("warn", theme.WARN), ("err", theme.ERR), ("dim", theme.TEXT_DIM),
                              ("acc", theme.ACCENT)):
                tree.tag_configure(name, foreground=col)
            tree.bind("<<TreeviewSelect>>", lambda _e, k=key: self._on_select(k))
            tree.bind("<Double-1>", lambda _e, k=key: self._on_double(k))
            self.tables[key] = tree
            self.rows[key] = {}
            self.pages[key] = card
            return card

        table_page("indicators", "Indicatori di falso e di pericolo",
                   [("points", tr("Punti"), 56, False, "center"), ("cat", tr("Categoria"), 120, False, "w"),
                    ("title", tr("Indicatore"), 320, True, "w"), ("detail", tr("Dettaglio"), 360, True, "w")],
                   theme.ERR)
        table_page("route", "Percorso fra i server (dal mittente al destinatario)",
                   [("n", "#", 34, False, "center"), ("from", tr("Da (server che consegna)"), 220, True, "w"),
                    ("ip", "IP", 130, False, "w"), ("place", tr("Posizione"), 130, True, "w"),
                    ("org", "Org / ASN", 150, True, "w"), ("by", tr("A (server che riceve)"), 200, True, "w"),
                    ("proto", tr("Protocollo"), 92, False, "w"), ("date", tr("Data (UTC)"), 140, False, "center"),
                    ("delay", tr("Ritardo"), 74, False, "e")], "#f5b942")
        hc = table_page("headers", "Header", [("name", tr("Nome"), 210, False, "w"), ("value", tr("Valore"), 700, True, "w")])
        self.hdr_search = ctk.CTkEntry(hc.head, placeholder_text=tr("Filtra header"), height=22, width=200,
                                       font=self.fonts.small)
        self.hdr_search.pack(side="right")
        self.hdr_search.bind("<KeyRelease>", lambda _e: self._fill_headers())
        ctk.CTkButton(hc.head, text=tr("Sorgente completa"), height=20, width=0, corner_radius=3, fg_color="transparent",
                      border_width=1, border_color=theme.BORDER_STRONG, hover_color=theme.HOVER, text_color=theme.ACCENT,
                      font=self.fonts.small, command=self._show_source).pack(side="right", padx=(0, 8))
        lc = table_page("links", "Link nel messaggio",
                        [("url", "URL", 380, True, "w"), ("text", tr("Testo visibile"), 200, True, "w"),
                         ("host", "Host", 170, False, "w"), ("ips", "IP", 120, False, "w"),
                         ("notes", tr("Note"), 300, True, "w")], theme.WARN)
        for text, cmd in ((tr("urlscan") + " ↗", lambda: self._lookup_selected("links", "urlscan")),
                          ("VirusTotal ↗", lambda: self._lookup_selected("links", "vt")),
                          (tr("Copia"), lambda: self._copy_selected("links"))):
            self._head_btn(lc, text, cmd)
        ac = table_page("attachments", "Allegati (hash e tipo reale)",
                        [("name", tr("Nome"), 230, True, "w"), ("type", tr("Tipo dichiarato"), 150, False, "w"),
                         ("magic", tr("Tipo reale"), 150, False, "w"), ("size", tr("Byte"), 80, False, "e"),
                         ("sha256", "SHA-256", 300, True, "w"), ("notes", tr("Note"), 260, True, "w")], theme.ERR)
        for text, cmd in (("MalwareBazaar ↗", lambda: self._lookup_selected("attachments", "bazaar")),
                          ("VirusTotal ↗", lambda: self._lookup_selected("attachments", "vt")),
                          ("💾 " + tr("Salva…"), self._save_attachment)):
            self._head_btn(ac, text, cmd)
        ic = table_page("intel", "Servizi esterni",
                        [("ioc", tr("Indicatore"), 300, True, "w"), ("svc", tr("Servizio"), 120, False, "w"),
                         ("verdict", tr("Esito"), 96, False, "w"), ("summary", tr("Risultato"), 420, True, "w")],
                        theme.ACCENT)
        self._head_btn(ic, "🌐 " + tr("Interroga ora"), self._run_intel)

        # mappa
        frame = ctk.CTkFrame(self.pages_box, fg_color=theme.PANEL, corner_radius=4, border_width=1, border_color=theme.BORDER)
        self.map = MailMap(frame, f, on_select=self._on_map_select, dark=self.settings.map_dark)
        self.map.vector = self.vector
        self.map.pack(fill="both", expand=True, padx=1, pady=1)
        self.map.on_detach = lambda: self._toggle_float("map")
        self.map.on_trace_close = self._toggle_route
        self.map.on_locate = lambda: self.map.fit_route()
        self.map.heat = self.settings.map_heat
        self.map.heat_btn.configure(text_color=theme.ACCENT if self.map.heat else theme.TEXT_FAINT)
        self.map.on_heat = self._set_map_heat
        self.map.geo_ok = self.ctx.geo.available
        self.pages["map"] = frame
        # grafo
        gframe = ctk.CTkFrame(self.pages_box, fg_color=theme.PANEL, corner_radius=4, border_width=1, border_color=theme.BORDER)
        self.graph = GraphView(gframe, f, on_select=self._on_graph_select)
        self.graph.pack(fill="both", expand=True, padx=1, pady=1)
        self.graph.detach_btn = self.graph.add_tool("⧉", lambda: self._toggle_float("graph"))
        self.graph.set_legend(tr("email al centro · percorso dei server in arancio\n"
                                 "rosso = indicatore sospetto · doppio clic = apri/chiudi"))
        self.pages["graph"] = gframe
        hold = ctk.CTkFrame(self.pages_box, fg_color=theme.PANEL, corner_radius=4, border_width=1, border_color=theme.BORDER)
        inner = ctk.CTkFrame(hold, fg_color="transparent")
        inner.place(relx=0.5, rely=0.45, anchor="center")
        ctk.CTkLabel(inner, text="⧉", font=(theme.mono_font(), 28), text_color=theme.ACCENT).pack()
        ctk.CTkLabel(inner, text=tr("Il pannello è in una finestra separata."), font=f.body,
                     text_color=theme.TEXT_SOFT).pack(pady=(4, 10))
        button(inner, tr("Riaggancia"), lambda: self._toggle_float(self.tab), primary=True).pack()
        self.map_holder = hold
        self.pages["config"] = self._build_config(self.pages_box)

    def _head_btn(self, card, text: str, cmd) -> None:
        ctk.CTkButton(card.head, text=text, height=20, width=0, corner_radius=3, fg_color="transparent", border_width=1,
                      border_color=theme.BORDER_STRONG, hover_color=theme.HOVER, text_color=theme.ACCENT,
                      font=self.fonts.small, command=cmd).pack(side="right", padx=(6, 0))

    def _show_tab(self, key: str) -> None:
        self.tab = key
        self.tabbar.select(key)
        fl = self._floating
        for k, page in self.pages.items():
            if k in FLOAT_PAGES and fl.get(k):
                continue
            if k == key:
                page.grid(row=0, column=0, sticky="nsew")
            else:
                page.grid_remove()
        if key in FLOAT_PAGES and fl.get(key):
            self.map_holder.grid(row=0, column=0, sticky="nsew")
        else:
            self.map_holder.grid_remove()
        if key in WIDE_PAGES:
            self.details_col.grid_remove()
            if key == "config":
                self._config_status()
        else:
            self.details_col.grid()
        if key in ("map", "graph"):
            self.log_card.grid_remove()
            self.det_card.grid(row=0, column=0, rowspan=2, sticky="nsew", pady=0)
        else:
            self.det_card.grid(row=0, column=0, rowspan=1, sticky="nsew", pady=0)
            self.log_card.grid(row=1, column=0, sticky="nsew", pady=(theme.GAP, 0))
        self.map.active = key == "map" or bool(fl.get("map"))
        self.graph.active = key == "graph" or bool(fl.get("graph"))
        if self.map.active:
            self.after(30, self.map.redraw)
            if self.report is not None and not getattr(self, "_map_fitted", False):
                self._map_fitted = True
                self.after(80, self.map.fit_route)
        if self.graph.active:
            self.graph._mark()

    # ---------------------------------------------------------------- pannelli staccabili (come PCSnex)
    def _toggle_float(self, name: str) -> None:
        w = self.pages[name]
        if not self._floating.get(name):
            w.grid_forget()
            self.tk.call("wm", "manage", w._w)
            title = {"map": tr("Mappa"), "graph": tr("Grafo")}[name]
            self.tk.call("wm", "title", w._w, f"EmailSnex · {title}")
            self.tk.call("wm", "geometry", w._w, f"1100x700+{self.winfo_rootx() + 40}+{self.winfo_rooty() + 40}")
            self.tk.call("wm", "protocol", w._w, "WM_DELETE_WINDOW", self.register(lambda n=name: self._toggle_float(n)))
            self._floating[name] = True
            if self.frameless:
                self._float_bar(name, w, title)
        else:
            bar = self._float_bars.pop(name, None)
            if bar is not None:
                bar.destroy()
            self.tk.call("wm", "forget", w._w)
            self._floating[name] = False
        self.map.detach_btn.configure(text="⇲" if self._floating.get("map") else "⧉")
        self.graph.detach_btn.configure(text="⇲" if self._floating.get("graph") else "⧉")
        self._show_tab(self.tab)
        if name == "map":
            self.after(80, self.map.redraw)
        else:
            self.graph.active = True
            self.graph._mark()

    def _float_bar(self, name: str, w, title: str) -> None:
        win = frameless.WmHandle(w)
        bar = ctk.CTkFrame(w, fg_color=theme.BG, corner_radius=0, height=34)
        bar.pack_propagate(False)
        logo = theme.logo(12)
        brand = (ctk.CTkLabel(bar, text="", image=logo) if logo is not None else
                 ctk.CTkLabel(bar, text=APP_NAME.upper(), font=(theme.mono_font(), 12, "bold")))
        brand.pack(side="left", padx=(12, 0))
        label = ctk.CTkLabel(bar, text=f"   ·   {title}", font=self.fonts.bold, text_color=theme.TEXT_SOFT)
        label.pack(side="left")
        window_buttons(win, bar, lambda n=name: self._toggle_float(n)).pack(side="right")
        ctk.CTkButton(bar, text="⇲  " + tr("Riaggancia"), height=24, width=0, corner_radius=4, fg_color="transparent",
                      hover_color=theme.HOVER, border_width=1, border_color=theme.BORDER_STRONG, text_color=theme.ACCENT,
                      font=self.fonts.small, command=lambda n=name: self._toggle_float(n)).pack(side="right", padx=(0, 8))
        first = w.pack_slaves()
        bar.pack(side="top", fill="x", padx=1, pady=(1, 0), **({"before": first[0]} if first else {}))
        for x in (bar, brand, label):
            frameless.enable_drag(win, x)
        self._float_bars[name] = bar
        self._float_frameless(name, bar, win)

    def _float_frameless(self, name: str, bar, win, n: int = 0) -> None:
        if self._float_bars.get(name) is not bar:
            return
        done = False
        try:
            win.widget.update_idletasks()
            if win.widget.winfo_viewable() and frameless.toplevel_ready(win):
                done = frameless.make_frameless(win, border_color=theme.BORDER)
        except tk.TclError:
            return
        if not done and n < 25:
            self.after(120, lambda: self._float_frameless(name, bar, win, n + 1))

    # ---------------------------------------------------------------- dettagli e log
    def _build_details(self, parent) -> None:
        right = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0, width=DETAILS_WIDTH)
        right.grid(row=2, column=1, sticky="ns", padx=(theme.GAP, 0))
        self.details_col = right
        right.grid_propagate(False)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(0, weight=3)
        right.grid_rowconfigure(1, weight=2)
        det = Card(right, tr("Dettagli"), self.fonts)
        det.grid(row=0, column=0, sticky="nsew")
        self.det_card = det
        self.details = ctk.CTkTextbox(det.body, font=self.fonts.mono, wrap="word")
        self.details.pack(fill="both", expand=True)
        self._set_details(tr("Seleziona una riga, un punto della mappa o un nodo del grafo per vederne i dettagli."))
        log = Card(right, "Log", self.fonts)
        log.grid(row=1, column=0, sticky="nsew", pady=(theme.GAP, 0))
        self.log_card = log
        self.console = ctk.CTkTextbox(log.body, font=ctk.CTkFont(family=theme.mono_font(), size=10),
                                      text_color=theme.TEXT_SOFT, wrap="word")
        self.console.pack(fill="both", expand=True)
        self.console.tag_config("ok", foreground=theme.OK)
        self.console.tag_config("err", foreground=theme.ERR)
        self.console.tag_config("warn", foreground=theme.WARN)
        self.console.configure(state="disabled")

    def _build_footer(self) -> None:
        footer = ctk.CTkFrame(self, fg_color=theme.BG, corner_radius=0, height=26)
        footer.grid(row=4, column=0, sticky="ew")
        footer.grid_propagate(False)
        footer.grid_columnconfigure(0, weight=1)
        footer.grid_rowconfigure(0, weight=1)
        self.status_label = ctk.CTkLabel(footer, text=tr("Pronto."), font=self.fonts.small, text_color=theme.TEXT_SOFT,
                                         anchor="w")
        self.status_label.grid(row=0, column=0, sticky="ew", padx=(16, 8))
        self.busy_bar = ctk.CTkProgressBar(footer, mode="indeterminate", width=90, height=4)
        self.busy_bar.grid(row=0, column=1, padx=(0, 14))
        self.busy_bar.grid_remove()
        ctk.CTkLabel(footer, text="Ctrl+O  " + tr("apri") + "   F5  " + tr("rianalizza") + "   F1  " + tr("Manuale").lower(),
                     font=self.fonts.tiny,
                     text_color=theme.TEXT_FAINT).grid(row=0, column=3, sticky="e", padx=(0, 16))
        credits = ctk.CTkLabel(footer, text=CREDITS + "  ·  " + tr("Info e licenze"), font=self.fonts.tiny,
                               text_color=theme.TEXT_DIM, cursor="hand2")
        credits.grid(row=0, column=4, sticky="e", padx=(0, 16))
        credits.bind("<Button-1>", lambda _e: about.show(self, self.fonts))

    # ================================================================ config
    def _build_config(self, parent):
        page = ctk.CTkScrollableFrame(parent, fg_color="transparent", corner_radius=0)
        page.grid_columnconfigure((0, 1), weight=1, uniform="cfg")
        f = self.fonts

        def note(master, text):
            lab = ctk.CTkLabel(master, text=text, font=f.small, text_color=theme.TEXT_DIM, justify="left", anchor="w",
                               wraplength=440)

            def fit(e, w=lab):
                wl = max(120, e.width - 8)
                if w.winfo_exists() and abs(int(w.cget("wraplength")) - wl) > 2:
                    w.configure(wraplength=wl)
            master.bind("<Configure>", fit, add="+")
            return lab

        def field(master, row, label, width=160):
            ctk.CTkLabel(master, text=label, font=f.caption, text_color=theme.TEXT_FAINT, anchor="w").grid(
                row=row, column=0, sticky="w", pady=4, padx=(0, 10))
            e = ctk.CTkEntry(master, width=width, height=30, font=f.mono)
            e.grid(row=row, column=1, sticky="ew", pady=4)
            return e

        def status_block(b, row, key):
            lab = ctk.CTkLabel(b, text="", font=f.mono, text_color=theme.TEXT_SOFT, anchor="w", justify="left",
                               wraplength=440)
            lab.grid(row=row, column=0, columnspan=2, sticky="ew", pady=(8, 4))
            bar = ctk.CTkProgressBar(b, height=6)
            bar.set(0)
            bar.grid(row=row + 1, column=0, columnspan=2, sticky="ew", pady=4)
            setattr(self, f"{key}_status", lab)
            setattr(self, f"{key}_bar", bar)

        # --- database città e ASN
        db = Card(page, tr("Database città e ASN degli IP") + " · DB-IP Lite", f)
        db.grid(row=0, column=0, sticky="nsew", padx=(0, theme.GAP // 2), pady=(0, theme.GAP))
        b = db.body
        b.grid_columnconfigure(0, weight=1)
        note(b, tr("Posizione (città) e organizzazione (ASN) di ogni IP del percorso, per la mappa e il grafo. Database "
                   "gratuiti di db-ip.com, CC BY 4.0: circa 70 MB da scaricare nella cartella data/ di EmailSnex.")).grid(row=0, column=0, columnspan=2, sticky="ew")
        status_block(b, 1, "db")
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        button(row, tr("Scarica / aggiorna"), lambda: self._job("db", self._download_db), primary=True).pack(side="left")
        button(row, tr("Scegli file .mmdb…"), self._pick_db).pack(side="left", padx=(8, 0))
        button(row, tr("Interrompi"), lambda: self._cancel.__setitem__("db", True), danger=True).pack(side="left", padx=(8, 0))

        # --- mappa vettoriale
        mp = Card(page, tr("Mappa vettoriale · livello città"), f)
        mp.grid(row=0, column=1, sticky="nsew", padx=(theme.GAP // 2, 0), pady=(0, theme.GAP))
        b = mp.body
        b.grid_columnconfigure(0, weight=1)
        note(b, tr("Mappa Natural Earth (pubblico dominio): coste, confini, fiumi e nomi delle città. "
                   "'Scarica mappa' scarica una volta il livello città (~60 MB, ~10 MB su disco in data/); finché manca "
                   "si vede la versione base inclusa.")).grid(row=0, column=0, sticky="ew")
        self.sw_dark = ctk.CTkSwitch(b, text=tr("Mappa scura"), font=f.body, command=self._toggle_dark)
        if self.settings.map_dark:
            self.sw_dark.select()
        self.sw_dark.grid(row=0, column=1, sticky="ne", padx=(10, 0))
        status_block(b, 1, "tiles")
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        button(row, tr("Scarica mappa"), lambda: self._job("tiles", self._download_vector), primary=True).pack(side="left")
        button(row, tr("Interrompi"), lambda: self._cancel.__setitem__("tiles", True), danger=True).pack(side="left", padx=(8, 0))
        button(row, tr("Apri cartella dati"), lambda: self._open_dir(DATA_DIR)).pack(side="left", padx=(8, 0))
        button(row, tr("Cartella export"), lambda: self._open_dir(CAPTURES_DIR)).pack(side="left", padx=(8, 0))

        # --- liste
        ls = Card(page, tr("Liste di reputazione · range cloud · Public Suffix List"), f)
        ls.grid(row=1, column=0, sticky="nsew", padx=(0, theme.GAP // 2), pady=(0, theme.GAP))
        b = ls.body
        b.grid_columnconfigure(0, weight=1)
        note(b, tr("Offline e senza chiavi: URLhaus (domini malware), nodi di uscita Tor, StevenBlack (tracker), range "
                   "pubblici di AWS / Google / Azure / Cloudflare / Oracle e la Public Suffix List (dominio organizzativo "
                   "esatto per l'allineamento DMARC). Si scaricano solo da qui.")).grid(row=0, column=0, columnspan=2, sticky="ew")
        status_block(b, 1, "lists")
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        button(row, tr("Scarica / aggiorna liste"), lambda: self._job("lists", self._download_lists), primary=True).pack(side="left")
        button(row, tr("Interrompi"), lambda: self._cancel.__setitem__("lists", True), danger=True).pack(side="left", padx=(8, 0))

        # --- DNS e rete
        dn = Card(page, tr("DNS e rete"), f)
        dn.grid(row=1, column=1, sticky="nsew", padx=(theme.GAP // 2, 0), pady=(0, theme.GAP))
        b = dn.body
        b.grid_columnconfigure(1, weight=1)
        note(b, tr("Con le query DNS EmailSnex verifica davvero SPF, DKIM e DMARC, cerca il reverse DNS degli IP e i record "
                   "del dominio. Server vuoto = resolver di Windows (con dnspython) oppure 1.1.1.1 e 8.8.8.8; se la "
                   "porta 53 è bloccata si passa da solo a DNS-over-HTTPS. Spamhaus non risponde ai resolver pubblici: "
                   "per le sue liste usa il DNS del tuo provider.")).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.e_dns = field(b, 1, tr("SERVER DNS"), 220)
        self.e_dns.insert(0, self.settings.dns_servers or "")
        self.e_dns.configure(placeholder_text="es. 192.168.1.1, 9.9.9.9")
        self.e_timeout = field(b, 2, tr("TIMEOUT (s)"), 80)
        self.e_timeout.insert(0, str(self.settings.dns_timeout))
        self.var_ipapi = tk.BooleanVar(value=self.settings.ip_api)
        ctk.CTkCheckBox(b, text=tr("posizione da ip-api.com se manca il database (l'IP viene inviato, HTTP)"),
                        variable=self.var_ipapi, font=f.small, checkbox_width=16, checkbox_height=16, border_width=1,
                        corner_radius=3).grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.var_free = tk.BooleanVar(value=self.settings.intel_free)
        ctk.CTkCheckBox(b, text=tr("servizi senza chiave con 'Interroga servizi' (RDAP, DNSBL, urlscan, OTX)"),
                        variable=self.var_free, font=f.small, checkbox_width=16, checkbox_height=16, border_width=1,
                        corner_radius=3).grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.e_protect = field(b, 5, tr("DOMINI DA PROTEGGERE"), 220)
        self.e_protect.insert(0, getattr(self.settings, "protect_domains", "") or "")
        self.e_protect.configure(placeholder_text=tr("es. miaazienda.it, banca.it"))
        note(b, tr("I tuoi domini (oltre a quelli dei destinatari): l'analisi approfondita segnala i domini e i nomi "
                   "visualizzati che li imitano.")).grid(row=6, column=0, columnspan=2, sticky="ew", pady=(2, 0))
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=7, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        button(row, tr("Salva"), self._save_net, primary=True).pack(side="left")
        self.net_status = ctk.CTkLabel(row, text="", font=f.small, text_color=theme.TEXT_DIM)
        self.net_status.pack(side="left", padx=(12, 0))

        # --- chiavi API
        ak = Card(page, tr("Servizi esterni · chiavi API (gratuite con registrazione)"), f)
        ak.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(0, theme.GAP))
        b = ak.body
        b.grid_columnconfigure(1, weight=1)
        note(b, tr("Facoltative: con la chiave, 'Interroga servizi' controlla IP, domini, URL e hash degli allegati anche su "
                   "questi servizi (gli indicatori vengono inviati al servizio; il contenuto dell'email no). Senza chiave "
                   "restano disattivi. Le chiavi sono salvate in config.json, che non va condiviso.")).grid(
            row=0, column=0, columnspan=4, sticky="ew", pady=(0, 6))
        self.key_entries = {}
        for i, (key, name, key_url, signup_url, what) in enumerate(intel.API_SERVICES, start=1):
            e = field(b, i, name, width=260)
            e.configure(show="•")
            e.insert(0, getattr(self.settings, key, "") or "")
            self.key_entries[key] = e
            ctk.CTkLabel(b, text=what, font=f.small, text_color=theme.TEXT_DIM, anchor="w").grid(
                row=i, column=2, sticky="w", padx=(10, 0))
            links = ctk.CTkFrame(b, fg_color="transparent")
            links.grid(row=i, column=3, sticky="e", padx=(8, 0))
            button(links, tr("Registrati") + " ↗", lambda u=signup_url: _open_target(u), height=28).pack(side="left")
            button(links, tr("Chiave API") + " ↗", lambda u=key_url: _open_target(u), height=28).pack(side="left", padx=(6, 0))
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=len(intel.API_SERVICES) + 1, column=0, columnspan=4, sticky="ew", pady=(8, 0))
        button(row, tr("Salva chiavi"), self._save_keys, primary=True).pack(side="left")
        self.keys_status = ctk.CTkLabel(row, text="", font=f.small, text_color=theme.TEXT_DIM)
        self.keys_status.pack(side="left", padx=(12, 0))

        # --- lingua
        lg = Card(page, tr("Lingua") + " · Language", f)
        lg.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(0, theme.GAP))
        b = lg.body
        self.lang_menu = ctk.CTkOptionMenu(b, values=list(LANGUAGES.values()), width=220, height=30, font=f.body,
                                           dropdown_font=f.body, command=self._set_language)
        self.lang_menu.set(LANGUAGES[language()])
        self.lang_menu.pack(side="left")
        button(b, tr("Termini d'uso"), lambda: welcome.show_terms(self)).pack(side="left", padx=(10, 0))
        note(b, tr("Lingua dell'interfaccia e dei report.")).pack(side="left", padx=(12, 0), fill="x", expand=True)

        # --- aggiornamenti
        up = Card(page, tr("Aggiornamenti"), f)
        up.grid(row=4, column=0, columnspan=2, sticky="nsew")
        b = up.body
        b.grid_columnconfigure(1, weight=1)
        note(b, tr("Controlla se è uscita una versione nuova (ora hai la {v}). Il controllo parte solo da questo pulsante "
                   "e non scarica niente.", v=__version__)).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.e_update = field(b, 1, tr("Indirizzo"), width=320)
        self.e_update.insert(0, self.settings.update_url or updates.DEFAULT_URL)
        row = ctk.CTkFrame(b, fg_color="transparent")
        row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        button(row, tr("Controlla aggiornamenti"), self._check_update, primary=True).pack(side="left")
        self.update_status = ctk.CTkLabel(b, text="", font=f.small, text_color=theme.TEXT_DIM, anchor="w", justify="left")
        self.update_status.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        return page

    def _config_status(self) -> None:
        g, a = self.ctx.geo, self.ctx.asn
        if "db" in self._job_error:
            self.db_status.configure(text=tr("errore: {e}", e=self._job_error["db"]), text_color=theme.ERR)
        elif "db" not in self._jobs:
            txt = (f"{tr('città')}: {g.path}  ·  {g.description()}" if g.available else tr("città: non presente"))
            txt += "\nASN: " + (a.path if a.available and a.path else tr("non presente"))
            self.db_status.configure(text=txt, text_color=theme.OK if g.available else theme.WARN)
        if "tiles" not in self._jobs:
            p10 = find_data(VECTOR_10M)
            if "tiles" in self._job_error:
                self.tiles_status.configure(text=tr("errore: {e}", e=self._job_error["tiles"]), text_color=theme.ERR)
            elif p10:
                self.tiles_status.configure(text=tr("mappa a livello città installata") + f"\n{p10}", text_color=theme.OK)
            else:
                self.tiles_status.configure(text=tr("non ancora scaricata: si vede la versione base (stati e grandi città)"),
                                            text_color=theme.WARN)
        if "lists" not in self._jobs:
            d = self.ctx.describe()
            txt = f"{tr('reputazione')}: {d['reputation']}\ncloud: {d['cloud']}\nPSL: {d['psl']}"
            self.lists_status.configure(text=tr("errore: {e}", e=self._job_error["lists"]) + "\n" + txt
                                        if "lists" in self._job_error else txt,
                                        text_color=theme.ERR if "lists" in self._job_error else
                                        theme.OK if self.ctx.rep.available else theme.WARN)

    # ---------------------------------------------------------------- download (thread)
    def _job(self, name: str, fn) -> None:
        if name in self._jobs:
            return self.log(tr("operazione già in corso…"))
        self._jobs.add(name)
        self._cancel[name] = False
        self._job_error.pop(name, None)

        def run():
            try:
                fn()
            except InterruptedError:
                self.log(tr("download interrotto"))
            except Exception as e:  # noqa: BLE001
                self._job_error[name] = _describe_error(e)
                self.log(tr("errore: {e}", e=self._job_error[name]), "err")
            finally:
                self._jobs.discard(name)
                self._ui(self._config_status)
        threading.Thread(target=run, daemon=True).start()

    def _progress(self, key: str, label: str):
        last = [0.0]
        status, bar = getattr(self, f"{key}_status"), getattr(self, f"{key}_bar")

        def cb(done, total, what=""):
            now = time.monotonic()
            if now - last[0] > 0.25 or (total and done >= total):
                last[0] = now
                txt = f"{label} {what}  " + (tr("{a} MB di {b} MB", a=f"{done / 1e6:.1f}", b=f"{total / 1e6:.1f}") if total
                                              else tr("{a} MB", a=f"{done / 1e6:.1f}"))
                self._ui(lambda: (bar.set(done / total if total else 0), status.configure(text=txt, text_color=theme.TEXT_SOFT)))
        return cb

    def _download_db(self) -> None:
        os.makedirs(DATA_DIR, exist_ok=True)
        self.log(tr("download di DB-IP City Lite…"))
        cancel = lambda: self._cancel.get("db", False)  # noqa: E731
        self.ctx.geo.close()
        download_dbip(DATA_DIR, self._progress("db", "City"), cancel)
        self.log(tr("download di DB-IP ASN Lite…"))
        self.ctx.asn.close()
        download_dbip(DATA_DIR, self._progress("db", "ASN"), cancel, url_template=DBIP_ASN_URL, filename=DBIP_ASN_FILE)
        self.ctx.reload()
        self.map.geo_ok = self.ctx.geo.available
        self.log(tr("database DB-IP installati"), "ok")
        self._ui(self._hint, "")

    def _pick_db(self) -> None:
        p = filedialog.askopenfilename(title=tr("Database città (.mmdb)"), filetypes=[("MaxMind DB", "*.mmdb")])
        if not p:
            return
        self.settings.geo_db = p
        self.settings.save(CONFIG_FILE)
        self.ctx.reload()
        self.map.geo_ok = self.ctx.geo.available
        self._config_status()

    def _download_vector(self) -> None:
        os.makedirs(DATA_DIR, exist_ok=True)
        out = os.path.join(DATA_DIR, VECTOR_10M)
        cb = self._progress("tiles", "Natural Earth")
        download_10m(out, os.path.join(DATA_DIR, "ne-10m"), lambda what, got, total: cb(got, total, what),
                     lambda: self._cancel.get("tiles", False))
        self.log(tr("mappa a livello città scaricata"), "ok")
        self._ui(self._load_vector)

    def _download_lists(self) -> None:
        import urllib.request

        from ..geo import USER_AGENT
        os.makedirs(DATA_DIR, exist_ok=True)
        cancel = lambda: self._cancel.get("lists", False)  # noqa: E731
        errors = []
        cb = self._progress("lists", tr("liste"))
        try:
            download_reputation(DATA_DIR, lambda name, got, total: cb(got, total, name), cancel)
        except PartialDownload as e:
            errors += [f"{k}: {v}" for k, v in e.errors.items()]
        try:
            download_cloud(DATA_DIR, lambda name: self._ui(lambda: self.lists_status.configure(text=f"cloud: {name}")), cancel)
        except InterruptedError:
            raise
        except Exception as e:  # noqa: BLE001
            errors.append(f"cloud: {_describe_error(e)}")
        try:
            req = urllib.request.Request(PSL_URL, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read()
            if b"// ===BEGIN ICANN DOMAINS===" not in data:
                raise ValueError("file non valido")
            with open(os.path.join(DATA_DIR, PSL_FILE), "wb") as f:
                f.write(data)
        except Exception as e:  # noqa: BLE001
            errors.append(f"PSL: {_describe_error(e)}")
        try:
            from ..deep.hosting import download_asndrop
            n = download_asndrop(DATA_DIR)
            self.log(tr("ASN-DROP di Spamhaus: {n} reti", n=n), "ok")
        except Exception as e:  # noqa: BLE001
            errors.append(f"ASN-DROP: {_describe_error(e)}")
        self.ctx.reload()
        if errors:
            raise OSError("; ".join(errors))
        self.log(tr("liste scaricate"), "ok")

    def _load_vector(self) -> None:
        path = find_data(VECTOR_10M)
        path = path if path else VECTOR_50M
        if not os.path.isfile(path):
            return

        def done(vm: VectorMap) -> None:
            self._ui(self._vector_ready, vm)
        load_async(path, done)

    def _vector_ready(self, vm: VectorMap) -> None:
        self.vector = vm
        if hasattr(self, "map"):
            self.map.set_vector(vm)

    def _toggle_dark(self) -> None:
        self.settings.map_dark = bool(self.sw_dark.get())
        self.settings.save(CONFIG_FILE)
        self.map.dark = self.settings.map_dark
        self.map.clear_tile_cache()
        self.map._vpil.clear()
        self.map.redraw()

    def _set_map_heat(self, on: bool) -> None:
        self.settings.map_heat = on
        self.settings.save(CONFIG_FILE)

    def _save_net(self) -> None:
        self.settings.dns_servers = self.e_dns.get().strip()
        try:
            self.settings.dns_timeout = max(0.5, min(30.0, float(self.e_timeout.get().replace(",", "."))))
        except ValueError:
            pass
        self.settings.ip_api = bool(self.var_ipapi.get())
        self.settings.intel_free = bool(self.var_free.get())
        self.settings.protect_domains = ", ".join(
            d for d in (x.strip().lower() for x in self.e_protect.get().replace(";", ",").split(",")) if d)
        self.settings.save(CONFIG_FILE)
        self.net_status.configure(text=tr("salvato: vale dalla prossima analisi (F5)"), text_color=theme.OK)
        self.intel_label.configure(text=self._keys_text())

    def _save_keys(self) -> None:
        for k, e in self.key_entries.items():
            setattr(self.settings, k, e.get().strip())
        self.settings.save(CONFIG_FILE)
        n = sum(1 for e in self.key_entries.values() if e.get().strip())
        self.keys_status.configure(text=tr("salvate ({n} servizi attivi)", n=n), text_color=theme.OK)
        self.intel_label.configure(text=self._keys_text())

    def _check_update(self) -> None:
        url = self.e_update.get().strip()
        if url != (self.settings.update_url or updates.DEFAULT_URL):
            self.settings.update_url = url
            self.settings.save(CONFIG_FILE)
        self.update_status.configure(text=tr("controllo in corso…"), text_color=theme.TEXT_DIM)

        def run():
            try:
                info = updates.check(url)
            except Exception as e:  # noqa: BLE001
                msg = _describe_error(e)
                return self._ui(lambda: self.update_status.configure(text=tr("controllo non riuscito: {e}", e=msg),
                                                                     text_color=theme.ERR))
            if not info["newer"]:
                txt, col = tr("Hai già l'ultima versione ({v}).", v=__version__), theme.OK
            else:
                txt, col = tr("È disponibile la versione {new}: {u}", new=info["version"], u=info["url"]), theme.WARN
            self._ui(lambda: self.update_status.configure(text=txt, text_color=col))
        threading.Thread(target=run, daemon=True).start()

    def _toggle_online(self) -> None:
        self.settings.online = bool(self.sw_online.get())
        self.settings.save(CONFIG_FILE)
        self._paint_mode()
        self.log(tr("query DNS attive: rianalizza con F5") if self.settings.online else
                 tr("modalità offline: niente DNS (SPF/DKIM/DMARC non verificati)"))

    def _toggle_auto(self) -> None:
        self.settings.auto_intel = bool(self.sw_auto.get())
        self.settings.save(CONFIG_FILE)

    # ================================================================ apertura e analisi
    def _open_dialog(self) -> None:
        p = filedialog.askopenfilename(title=tr("Apri email"), filetypes=FILETYPES,
                                       initialdir=self.settings.last_dir or os.path.expanduser("~"))
        if p:
            self.settings.last_dir = os.path.dirname(p)
            self.settings.save(CONFIG_FILE)
            self._open_path(p)

    def _open_path(self, path: str, index: int | None = None) -> None:
        if self.busy:
            return self.log(tr("analisi già in corso…"))
        ext = os.path.splitext(path)[1].lower()
        if index is None and ext in (".mbox", ".mbx"):
            try:
                entries = mbox_entries(path)
            except Exception as e:  # noqa: BLE001
                return self.log(tr("mbox non leggibile: {e}", e=e), "err")
            if len(entries) > 1:
                return self._mbox_dialog(path, entries)
            index = 0

        def job():
            self._ui(self._reset_view)
            src = load(path, index or 0)
            self._analyze(src)
        self._run_bg(job)

    def _paste_dialog(self) -> None:
        win = ctk.CTkToplevel(self)
        win.title(tr("Incolla header"))
        win.geometry("760x560")
        win.transient(self)
        box = ctk.CTkFrame(win, fg_color=theme.PANEL, border_width=1, border_color=theme.BORDER, corner_radius=4)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        ctk.CTkLabel(box, text=tr("INCOLLA GLI HEADER (O IL MESSAGGIO COMPLETO)"), font=self.fonts.title,
                     text_color=theme.TEXT_DIM, anchor="w").pack(fill="x", padx=14, pady=(12, 2))
        ctk.CTkLabel(box, text=tr("Gmail: ⋮ → Mostra originale. Outlook: File → Proprietà → Intestazioni Internet. "
                                  "Outlook web: ⋯ → Visualizza → Visualizza dettagli messaggio."),
                     font=self.fonts.small, text_color=theme.TEXT_DIM, anchor="w", justify="left", wraplength=700).pack(
            fill="x", padx=14, pady=(0, 8))
        txt = ctk.CTkTextbox(box, font=self.fonts.mono, wrap="none")
        txt.pack(fill="both", expand=True, padx=14)
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=12)

        def go():
            text = txt.get("1.0", "end")
            win.destroy()
            try:
                src = from_text(text)
            except LoadError as e:
                return self.log(str(e), "err")
            self._run_bg(lambda: self._analyze(src))

        button(row, tr("Analizza"), go, primary=True).pack(side="right")
        button(row, tr("Annulla"), win.destroy).pack(side="right", padx=(0, 8))
        frameless.style_titlebar(win, theme.BG, theme.TEXT_SOFT, theme.BORDER)
        win.after(80, lambda: (win.lift(), txt.focus_set()))

    def _mbox_dialog(self, path: str, entries) -> None:
        win = ctk.CTkToplevel(self)
        win.title(tr("Scegli il messaggio"))
        win.geometry("900x520")
        win.transient(self)
        box = ctk.CTkFrame(win, fg_color=theme.PANEL, border_width=1, border_color=theme.BORDER, corner_radius=4)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        ctk.CTkLabel(box, text=tr("{n} MESSAGGI NEL FILE", n=len(entries)), font=self.fonts.title,
                     text_color=theme.TEXT_DIM, anchor="w").pack(fill="x", padx=14, pady=(12, 6))
        t = Table(box, [("n", "#", 40, False, "e"), ("date", tr("Data"), 190, False, "w"),
                        ("from", tr("Da"), 240, True, "w"), ("subj", tr("Oggetto"), 380, True, "w")])
        t.pack(fill="both", expand=True, padx=14)
        for e in entries:
            t.tree.insert("", "end", iid=str(e.index), values=(e.index + 1, e.date[:31], e.sender, e.subject))
        if entries:
            t.tree.selection_set("0")

        def go(_e=None):
            sel = t.tree.selection()
            if not sel:
                return
            win.destroy()
            self._open_path(path, int(sel[0]))
        t.tree.bind("<Double-1>", go)
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", padx=14, pady=12)
        button(row, tr("Analizza"), go, primary=True).pack(side="right")
        button(row, tr("Annulla"), win.destroy).pack(side="right", padx=(0, 8))
        frameless.style_titlebar(win, theme.BG, theme.TEXT_SOFT, theme.BORDER)
        win.after(80, win.lift)

    def _choose_mbox_again(self) -> None:
        if self.source and self.source.kind == "mbox" and self.source.path:
            self._open_path(self.source.path)

    def _reanalyze(self) -> None:
        if self.source is None:
            return self._open_dialog()
        src = self.source
        self._run_bg(lambda: self._analyze(src))

    def _analyze(self, src) -> None:
        """Nel thread di lavoro: analisi completa, poi la vista nel thread dell'interfaccia."""
        self._ui(self._reset_view)
        self._ui(self._show_state, tr("Analisi in corso…"), theme.WARN)
        self.log(tr("analisi di {f}", f=src.name))
        self.analyzer = build_analyzer(self.settings, DATA_DIR, self.ctx.geo, self.ctx.asn, self.ctx.rep, self.ctx.cloud)
        rep = self.analyzer.analyze(src, progress=lambda m: self.log("· " + m))
        self.log(tr("analisi completata in {s} s · {n} query DNS ({m})", s=f"{rep.duration:.1f}", n=len(rep.dns_log),
                    m=tr(rep.dns_mode)), "ok")
        self._ui(self._show_report, rep)
        if self.settings.auto_intel:
            self._ui(self._run_intel)

    # ================================================================ presentazione del report
    def _show_report(self, rep) -> None:
        self.report, self.source = rep, rep.source
        self._map_fitted = False
        self.file_label.configure(text=rep.source.name if len(rep.source.name) < 40 else rep.source.name[:37] + "…")
        self.page_title.configure(text=rep.subject or tr("(senza oggetto)"))
        if rep.source.kind == "mbox" and rep.source.count > 1:
            self.btn_mbox.grid()
        else:
            self.btn_mbox.grid_remove()
        notes = rep.source.notes + rep.notes
        self._hint("  ·  ".join(notes) if notes else ("" if self.ctx.geo.available else
                   tr("Database delle città assente: la mappa resta vuota. Scaricalo nel tab Config (DB-IP, gratuito).")))
        self._paint_verdict()
        self._fill_all()
        self.map.set_route(rep.nodes, rep.from_domain or "", rep.extra_nodes)
        nodes, edges = mailgraph.build(rep)
        self.graph.clear()
        self.graph.set_graph(nodes, edges)
        self._set_details(self._summary_details())
        if self.tab in ("config",):
            self._show_tab("summary")

    def _reset_view(self, forget_source: bool = False) -> None:
        """Svuota tutte le schede prima di una nuova analisi o di un confronto: nessun dato dell'email precedente
        resta a schermo (riepilogo, tabelle, mappa, grafo, approfondimento, dettagli, stato, finestra di confronto)."""
        self.report = None
        if forget_source:
            self.source = None
        self._map_fitted = False
        win = getattr(self, "_compare_win", None)
        if win is not None:
            try:
                win.destroy()
            except Exception:  # noqa: BLE001
                pass
            self._compare_win = None
        self.file_label.configure(text=tr("nessuna"))
        self.page_title.configure(text=tr("Apri un'email da analizzare"))
        self.btn_mbox.grid_remove()
        self._hint("")
        for c in (self.c_risk, self.c_auth, self.c_hops, self.c_delay, self.c_ind, self.c_items):
            c.set("—")
            c.value.configure(text_color=theme.TEXT)
        for k in ("SPF", "DKIM", "DMARC", "ARC", "RISCHIO"):
            self._status(k, "—")
        for key in list(self.tables):
            self._clear(key)
            card = self.pages.get(key)
            if card is not None and getattr(card, "count", None) is not None:
                card.count.configure(text="")
        for key in ("indicators", "route", "headers", "links", "attachments", "intel", "dns", "deep"):
            self.tabbar.set_count(key, "")
        for rt in (self.rt_auth, self.rt_dns, self.rt_deep):
            rt.clear()
            rt.done()
        self._render_empty()
        try:
            self.map.set_route([], "", [])
        except Exception:  # noqa: BLE001
            pass
        self.graph.clear()
        self.graph.set_graph([], [])
        self._set_details("")
        self._show_state(tr("Nessuna email aperta"), theme.TEXT_DIM)

    def _paint_verdict(self) -> None:
        rep = self.report
        col = risk.color_of(rep.level)
        self.c_risk.value.configure(text=f"{rep.level}/5 {tr(risk.VERDICTS[rep.level])}", text_color=col)
        au = rep.auth_summary()
        self.c_auth.value.configure(text=f"{au['SPF']} · {au['DKIM']} · {au['DMARC']}",
                                    text_color=theme.ERR if "fail" in (au["SPF"], au["DKIM"], au["DMARC"]) else
                                    theme.OK if (au["SPF"], au["DKIM"], au["DMARC"]) == ("pass",) * 3 else theme.TEXT)
        self.c_hops.set(len(rep.hops))
        self.c_delay.set(fmt_delay(rep.total_delay))
        self.c_ind.set(sum(1 for i in rep.indicators if i.points))
        self.c_ind.value.configure(text_color=theme.ERR if rep.level >= 3 else theme.WARN if rep.level else theme.TEXT)
        self.c_items.set(f"{len(rep.content.links)} · {len(rep.content.attachments)}")
        for k in ("SPF", "DKIM", "DMARC", "ARC"):
            v = au[k]
            self._status(k, v, RESULT_COLOR.get(v, theme.TEXT_FAINT))
        self._status("RISCHIO", f"{rep.level}/5 · {rep.score} {tr('punti')}", col)
        self._show_state(f"{tr(risk.VERDICTS[rep.level]).capitalize()} · {rep.score} {tr('punti')}", col)

    def _fill_all(self) -> None:
        rep = self.report
        self._fill_summary()
        self._fill_indicators()
        self._fill_route()
        self._fill_auth()
        self._fill_headers()
        self._fill_links()
        self._fill_attachments()
        self._fill_intel()
        self._fill_dns()
        self._fill_deep()
        tb = self.tabbar
        tb.set_count("indicators", sum(1 for i in rep.indicators if i.points) or "",
                     risk.color_of(rep.level) if rep.level else None)
        tb.set_count("route", len(rep.hops) or "")
        tb.set_count("headers", len(rep.headers) or "")
        tb.set_count("links", len(rep.content.links) or "", theme.WARN if any(ln.notes for ln in rep.content.links) else None)
        tb.set_count("attachments", len(rep.content.attachments) or "",
                     theme.ERR if any(a.notes for a in rep.content.attachments) else None)
        tb.set_count("intel", sum(len(v) for v in rep.intel.values()) or "")
        tb.set_count("dns", len(rep.dns_log) or "")
        self._count_deep()

    def _render_empty(self) -> None:
        rt = self.rt_summary
        rt.clear()
        rt.put(tr("Nessuna email aperta") + "\n", "big")
        rt.line(tr("Premi 'Apri email…' (Ctrl+O) e scegli un file .eml, .msg, .emlx, .mbox o .zip, oppure incolla gli "
                   "header copiati dal programma di posta."), "soft")
        rt.h(tr("Cosa analizza"))
        for t in (tr("percorso fra i server (Received): chi ha passato il messaggio a chi, quando, con quale protocollo e TLS"),
                  tr("posizione, organizzazione e reputazione di ogni IP, su mappa e grafo"),
                  tr("SPF, DKIM, DMARC e ARC verificati davvero con il DNS (non solo letti dagli header)"),
                  tr("indicatori di falso: mittente camuffato, domini civetta, Reply-To diverso, date incoerenti…"),
                  tr("link (testo visibile ≠ destinazione, URL accorciati, IP) e allegati (hash, tipo reale, macro)"),
                  tr("servizi esterni facoltativi: VirusTotal, AbuseIPDB, abuse.ch, Safe Browsing, urlscan, OTX…")):
            rt.line("  •  " + t)
        rt.h(tr("Dati locali"))
        d = self.ctx.describe()
        rt.kv(tr("città"), d["geo"], "ok" if self.ctx.geo.available else "warn")
        rt.kv("ASN", d["asn"], "ok" if self.ctx.asn.available else "warn")
        rt.kv(tr("reputazione"), d["reputation"], "ok" if self.ctx.rep.available else "dim")
        rt.kv("PSL", d["psl"], "dim")
        rt.done()

    # ---------------------------------------------------------------- riepilogo
    def _fill_summary(self) -> None:
        rep = self.report
        rt = self.rt_summary
        rt.clear()
        lvl = rep.level
        rt.put(f"{lvl}/5  {tr(risk.VERDICTS[lvl]).upper()}", "big", f"r{lvl}")
        rt.put(f"    {rep.score} {tr('punti')} · {sum(1 for i in rep.indicators if i.points)} {tr('indicatori')}\n", "dim")
        rt.put(tr("i punti degli indicatori si sommano; il totale dà il livello:") + "  ", "dim")
        for k in range(risk.MAX + 1):
            rt.put(f"{k} = {risk.band_text(k)}", f"r{k}" if k == lvl else "dim")
            rt.put("  ·  " if k < risk.MAX else "\n", "dim")
        top = [i for i in rep.indicators if i.points][:6]
        for i in top:
            rt.put(f"  {i.points:>2}  ", f"r{min(5, i.points)}", "hang")
            rt.put(i.title, "v", "hang")
            rt.put(f"  {i.detail}\n" if i.detail else "\n", "dim", "hang")
        if not top:
            rt.line(tr("Nessun segnale sospetto trovato."), "ok")
        rt.h(tr("Mittente e destinatari"))
        rt.kv(tr("Oggetto"), rep.subject)
        rt.kv(tr("Da"), f"{rep.from_name} <{rep.from_addr}>" if rep.from_name else rep.from_addr)
        rt.kv(tr("A"), rep.to)
        if rep.cc:
            rt.kv("Cc", rep.cc)
        rt.kv(tr("Rispondi a"), rep.reply_to or "—", "warn" if rep.reply_to and not rep.reply_to.endswith(rep.from_domain or "\0") else "v")
        rt.kv("Return-Path", rep.return_path or "—")
        if rep.sender:
            rt.kv("Sender", rep.sender)
        rt.kv(tr("Data"), rep.date)
        rt.kv("Message-ID", rep.message_id)
        rt.kv(tr("Programma"), rep.mailer or "—")
        rt.h(tr("Autenticazione"))
        au = rep.auth_summary()
        for k in ("SPF", "DKIM", "DMARC", "ARC"):
            v = au[k]
            extra = ""
            if k == "SPF" and rep.spf:
                extra = f"   {rep.spf.domain} · IP {rep.spf.ip or '—'}"
            if k == "DKIM" and rep.dkim:
                extra = "   " + ", ".join(f"{d.domain} ({d.result})" for d in rep.dkim)
            if k == "DMARC" and rep.dmarc:
                extra = f"   p={rep.dmarc.policy or '—'} · {rep.dmarc.domain}"
            rt.put(f"{k:<16}", "k")
            rt.put(v, {"pass": "ok", "fail": "err", "softfail": "warn", "permerror": "err"}.get(v, "dim"))
            rt.put(extra + "\n", "soft")
        rt.h(tr("Percorso"))
        if rep.nodes:
            for i, n in enumerate(rep.nodes, 1):
                rt.put(f"  {i:>2}  ", "acc", "hang")
                rt.put(n.name, "v", "hang")
                rt.put(f"  {n.ip}  {n.place}  {n.org}".rstrip() + f"   · {tr(ROLE.get(n.role, n.role))}\n", "dim", "hang")
            rt.kv(tr("tempo totale"), fmt_delay(rep.total_delay))
        else:
            rt.line(tr("nessun Received: il messaggio non è passato da server di posta"), "dim")
        rt.h(tr("Contenuto"))
        c = rep.content
        rt.kv(tr("corpo"), f"{len(c.text):,} {tr('caratteri di testo')} · HTML {len(c.html):,}".replace(",", "."))
        rt.kv("link", f"{len(c.links)} ({len({ln.host for ln in c.links if ln.host})} host)")
        rt.kv(tr("allegati"), ", ".join(a.filename for a in c.attachments) or "—",
              "err" if any(a.notes for a in c.attachments) else "v")
        rt.h("File")
        s = rep.source
        rt.kv(tr("nome"), s.name)
        rt.kv(tr("formato"), s.kind + (f" · {tr('messaggio')} {s.index + 1}/{s.count}" if s.count > 1 else ""))
        rt.kv(tr("dimensione"), f"{s.size:,} byte".replace(",", "."))
        if s.path:
            rt.kv(tr("percorso"), s.path)
        for k, v in s.hash_rows():
            rt.kv(tr(k), v)
        rt.kv(tr("analisi"), f"{rep.analyzed_at} · {rep.duration:.1f} s · DNS {rep.dns_mode}")
        rt.done()

    def _summary_details(self) -> str:
        rep = self.report
        return "\n".join([tr("EMAIL"), "", _kv(tr("oggetto"), rep.subject), _kv(tr("da"), rep.from_addr),
                          _kv(tr("dominio"), rep.from_domain), _kv(tr("pericolo"), f"{rep.level}/5 ({rep.score})"),
                          _kv(tr("passaggi"), len(rep.hops)), _kv("link", len(rep.content.links)),
                          _kv(tr("allegati"), len(rep.content.attachments))])

    # ---------------------------------------------------------------- tabelle
    def _clear(self, key: str) -> ttk.Treeview:
        t = self.tables[key]
        t.delete(*t.get_children())
        self.rows[key] = {}
        return t

    def _fill_indicators(self) -> None:
        t = self._clear("indicators")
        for k, i in enumerate(self.report.indicators):
            iid = f"i{k}"
            t.insert("", "end", iid=iid, values=(i.points, tr(i.category), i.title, i.detail),
                     tags=(f"risk{min(5, i.points)}" if i.points else "dim",) + (("odd",) if k % 2 else ()))
            self.rows["indicators"][iid] = i
        self.pages["indicators"].count.configure(text=str(len(self.report.indicators)))

    def _fill_route(self) -> None:
        t = self._clear("route")
        rep = self.report
        for k, h in enumerate(rep.hops):
            info = rep.ip_info.get(h.from_ip, {})
            lvl = 0
            n = next((x for x in rep.nodes if x.ip and x.ip == h.from_ip), None)
            if n is not None:
                lvl = n.risk
            tags = [f"risk{lvl}"] if lvl else []
            if h.delay is not None and h.delay < -60:
                tags = ["err"]
            if k % 2:
                tags.append("odd")
            t.insert("", "end", iid=f"h{k}", tags=tuple(tags), values=(
                h.index, h.from_name, h.from_ip, info.get("place", ""), " ".join(x for x in (info.get("asn"), info.get("org")) if x),
                h.by_host, (h.protocol or "") + (" 🔒" if h.encrypted else ""),
                h.date.astimezone(__import__("datetime").timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if h.date else h.date_raw[:24],
                fmt_delay(h.delay)))
            self.rows["route"][f"h{k}"] = h
        self.pages["route"].count.configure(text=f"{len(rep.hops)} · {fmt_delay(rep.total_delay)}")

    def _fill_headers(self) -> None:
        if self.report is None:
            return
        t = self._clear("headers")
        q = self.hdr_search.get().strip().lower()
        n = 0
        for k, (name, value) in enumerate(self.report.headers):
            if q and q not in name.lower() and q not in value.lower():
                continue
            low = name.lower()
            tag = "acc" if low in ("from", "to", "subject", "date", "reply-to", "return-path", "message-id") else \
                "warn" if low.startswith(("received", "authentication-results", "arc-", "dkim", "received-spf")) else ""
            t.insert("", "end", iid=f"x{k}", values=(name, value[:400]), tags=((tag,) if tag else ()) + (("odd",) if n % 2 else ()))
            self.rows["headers"][f"x{k}"] = (name, value)
            n += 1
        self.pages["headers"].count.configure(text=str(n))

    def _fill_links(self) -> None:
        t = self._clear("links")
        rep = self.report
        for k, ln in enumerate(rep.content.links):
            info = rep.link_hosts.get(ln.host, {})
            raw = list(ln.notes) + ([info["lookalike"]] if info.get("lookalike") else []) + \
                ([ln.reputation] if ln.reputation else []) + ([info["note"]] if info.get("note") else [])
            notes = [tr_parts(x) for x in ln.notes] + raw[len(ln.notes):]
            # gravità decisa sui testi originali (italiani), non su quelli tradotti
            serious = [x for x in raw if "http)" not in x]
            tag = "err" if any(w in " ".join(serious) for w in ("mostra", "malware", "civetta", "imita", "'@'")) else \
                "warn" if serious else ""
            t.insert("", "end", iid=f"l{k}", values=(ln.url[:300], ln.text[:120], ln.host, ", ".join(ln.ips[:2]),
                                                    "; ".join(notes)),
                     tags=((tag,) if tag else ()) + (("odd",) if k % 2 else ()))
            self.rows["links"][f"l{k}"] = ln
        self.pages["links"].count.configure(text=str(len(rep.content.links)))

    def _fill_attachments(self) -> None:
        t = self._clear("attachments")
        for k, a in enumerate(self.report.content.attachments):
            t.insert("", "end", iid=f"a{k}", values=(a.filename, a.content_type, a.magic or "—", f"{a.size:,}".replace(",", "."),
                                                    a.sha256, "; ".join(tr_parts(n) for n in a.notes) or "—"),
                     tags=(("err",) if a.notes else ()) + (("odd",) if k % 2 else ()))
            self.rows["attachments"][f"a{k}"] = a
        self.pages["attachments"].count.configure(text=str(len(self.report.content.attachments)))

    def _fill_intel(self) -> None:
        t = self._clear("intel")
        if self.report is None:
            return
        k = 0
        for ioc, res in (self.report.intel or {}).items():
            for svc, r in res.items():
                v = r.get("verdict", "unknown")
                tag = {"malicious": "err", "suspicious": "warn", "clean": "ok", "error": "dim", "unknown": "dim"}.get(v, "")
                t.insert("", "end", iid=f"s{k}", values=(ioc, svc, tr(VERDICT_TEXT.get(v, v)), r.get("summary", "")),
                         tags=(tag,) + (("odd",) if k % 2 else ()))
                self.rows["intel"][f"s{k}"] = (ioc, svc, r)
                k += 1
        if not k:
            iocs = self.report.iocs()
            t.insert("", "end", iid="hint", values=(
                tr("{a} IP · {b} domini · {c} URL · {d} hash pronti", a=len(iocs["ip"]), b=len(iocs["domain"]),
                   c=len(iocs["url"]), d=len(iocs["hash"])), "", "",
                tr("premi 'Interroga ora': gli indicatori (non il contenuto dell'email) vengono inviati ai servizi")), tags=("dim",))
        self.pages["intel"].count.configure(text=str(k) if k else "")

    # ---------------------------------------------------------------- autenticazione e DNS
    def _fill_auth(self) -> None:
        rep = self.report
        rt = self.rt_auth
        rt.clear()

        def res(v: str) -> str:
            return {"pass": "ok", "fail": "err", "softfail": "warn", "neutral": "warn", "permerror": "err",
                    "temperror": "warn"}.get(v, "dim")
        rt.h("SPF · " + tr("il server che ha consegnato era autorizzato?"))
        s = rep.spf
        if s:
            rt.put(f"{'esito':<16}", "k")
            rt.put(s.result.upper() + "\n", res(s.result))
            rt.kv(tr("dominio"), f"{s.domain}  ({tr('dalla busta: Return-Path')})" if s.domain else "—")
            rt.kv("IP", f"{s.ip}  ·  {rep.spf_ip_source}" if s.ip else "—")
            if s.helo:
                rt.kv("HELO", s.helo)
            if s.mechanism:
                rt.kv(tr("meccanismo"), s.mechanism)
            if s.reason:
                rt.kv(tr("motivo"), tr_parts(s.reason), res(s.result))
            if s.record:
                rt.kv(tr("record"), s.record, "m")
            if s.lookups:
                rt.kv(tr("lookup DNS"), f"{s.lookups} / 10")
            if s.trace:
                rt.put(tr("valutazione") + "\n", "k")
                for ln in s.trace:
                    rt.line("    " + ln, "m")
        rt.h("DKIM · " + tr("firme crittografiche del dominio"))
        if not rep.dkim:
            rt.line(tr("nessuna firma DKIM nel messaggio"), "dim")
        for d in rep.dkim:
            rt.put(f"{'esito':<16}", "k")
            rt.put(d.result.upper(), res(d.result))
            rt.put(f"   d={d.domain}  s={d.selector}\n", "v")
            rt.kv(tr("algoritmo"), f"{d.algorithm} · {d.canon}" + (f" · {d.key_bits} bit" if d.key_bits else ""))
            if d.body_ok is not None:
                rt.kv(tr("hash corpo"), tr("corrisponde") if d.body_ok else tr("DIVERSO (corpo modificato)"),
                      "ok" if d.body_ok else "err")
            rt.kv(tr("header firmati"), ", ".join(d.headers), "m")
            if d.identity:
                rt.kv(tr("identità (i=)"), d.identity)
            if d.signed_at:
                rt.kv(tr("firmata il"), d.signed_at + " UTC" + (f" · {tr('scade')} {d.expires} UTC" if d.expires else ""))
            if d.reason:
                rt.kv(tr("note"), tr_parts(d.reason), res(d.result) if d.result != "pass" else "warn")
            if d.key_record:
                rt.kv(tr("chiave DNS"), f"{d.selector}._domainkey.{d.domain}: {d.key_record}", "m")
            rt.line()
        rt.h("DMARC · " + tr("cosa chiede di fare il dominio del From"))
        m = rep.dmarc
        if m:
            rt.put(f"{'esito':<16}", "k")
            rt.put(m.result.upper() + "\n", res(m.result))
            rt.kv(tr("dominio From"), m.domain)
            rt.kv(tr("record"), (m.record_domain + ": " + m.record) if m.record else "—", "m")
            rt.kv(tr("politica"), f"p={m.policy or '—'}" + (f" sp={m.sp}" if m.sp else "") + f" pct={m.pct} adkim={m.adkim} aspf={m.aspf}")
            rt.kv(tr("SPF allineato"), tr("sì") if m.spf_aligned else tr("no"), "ok" if m.spf_aligned else "warn")
            rt.kv(tr("DKIM allineato"), tr("sì") if m.dkim_aligned else tr("no"), "ok" if m.dkim_aligned else "warn")
            if m.disposition:
                rt.kv(tr("azione richiesta"), tr(m.disposition), "err")
            if m.reason:
                rt.kv(tr("motivo"), tr_parts(m.reason), "soft")
            if m.rua:
                rt.kv(tr("report a"), m.rua, "m")
        rt.h("ARC · " + tr("catena di autenticazione dei server di inoltro"))
        a = rep.arc
        if a and a.instances:
            rt.put(f"{'catena':<16}", "k")
            rt.put(a.chain.upper() + f"   {a.instances} {tr('istanze')}\n", res(a.chain))
            for x in a.sets:
                rt.kv(f"i={x['i']}", f"{x['domain']} (s={x['selector']}) · seal {x['seal']} · cv={x['cv']} · AMS {x['ams']}", "v")
                if x.get("aar"):
                    rt.line("                " + x["aar"], "m", "hangkv")
        else:
            rt.line(tr("nessuna firma ARC"), "dim")
        rt.h(tr("Verdetti scritti dai server di passaggio (Authentication-Results)"))
        if not rep.auth_results and not rep.received_spf:
            rt.line(tr("nessuno"), "dim")
        for e in rep.auth_results:
            rt.put(f"{e.authserv[:30]:<32}", "k")
            rt.put(f"{e.method}=", "v")
            rt.put(e.result, res(e.result))
            rt.put("  " + " ".join(f"{k}={v}" for k, v in e.props.items()) + (f"  ({e.comment})" if e.comment else "") + "\n", "m")
        for d in rep.received_spf:
            rt.put(f"{'Received-SPF':<32}", "k")
            rt.put(d.get("result", ""), res(d.get("result", "")))
            rt.put("  " + " ".join(f"{k}={v}" for k, v in d.items() if k not in ("result", "comment")) + "\n", "m")
        if not rep.online:
            rt.line()
            rt.line(tr("Modalità offline: SPF, DKIM e DMARC non sono stati verificati. Attiva 'Query DNS (online)' e premi F5."), "warn")
        rt.done()

    def _fill_deep(self) -> None:
        rt = self.rt_deep
        rt.clear()
        try:
            from ..deep.render import to_richtext
            to_richtext(self.report, rt)
        except Exception as e:  # l'approfondimento non deve mai bloccare le altre schede
            rt.line(tr("Analisi approfondita non disponibile") + f": {type(e).__name__}: {e}", "err")
        rt.done()

    def _count_deep(self) -> None:
        try:
            from ..deep import all_findings
            n = [f for f in all_findings(self.report) if f.get("points")]
            self.tabbar.set_count("deep", len(n) or "", (theme.ERR if max(f["points"] for f in n) >= 3 else theme.WARN) if n else None)
        except Exception:
            self.tabbar.set_count("deep", "")

    def _fill_dns(self) -> None:
        rep = self.report
        rt = self.rt_dns
        rt.clear()
        for d, info in rep.domain_dns.items():
            rt.h(d)
            for k, vals in info.items():
                rt.kv(k, "\n".join([vals[0]] + ["                " + v for v in vals[1:]]) if vals else "—",
                      "m" if vals else "dim")
        if not rep.domain_dns:
            rt.line(tr("nessun dominio interrogato") + (" (" + tr("modalità offline") + ")" if not rep.online else ""), "dim")
        if rep.link_hosts:
            rt.h(tr("Host dei link"))
            for h, info in rep.link_hosts.items():
                rt.put(f"{h[:44]:<46}", "v")
                rt.put(", ".join(info.get("ips", [])[:3]) or info.get("note", "—"), "m" if info.get("ips") else "warn")
                extra = " · ".join(x for x in (info.get("reputation"), info.get("lookalike")) if x)
                rt.put(("   " + extra if extra else "") + "\n", "err" if extra else "dim")
        rt.h(tr("Query eseguite") + f" · {rep.dns_mode}")
        for q in rep.dns_log:
            rt.put(f"{q['type']:<6}", "acc")
            rt.put(f"{q['name'][:60]:<62}", "v")
            if q["error"]:
                rt.put(f"{tr('errore')}: {q['error']}", "warn")
            else:
                rt.put("; ".join(q["answers"]) or "NXDOMAIN / " + tr("nessuna risposta"), "m" if q["answers"] else "dim")
            rt.put(f"  {q['ms']} ms\n", "dim")
        rt.done()

    # ---------------------------------------------------------------- selezione
    def _on_select(self, key: str) -> None:
        sel = self.tables[key].selection()
        if not sel or sel[0] not in self.rows[key]:
            return
        obj = self.rows[key][sel[0]]
        rep = self.report
        if key == "indicators":
            text = [tr(obj.category).upper(), "", obj.title, "", obj.detail, "", _kv(tr("punti"), obj.points)]
        elif key == "route":
            h = obj
            info = rep.ip_info.get(h.from_ip, {})
            text = [f"{tr('PASSAGGIO')} {h.index}", "", _kv(tr("da"), h.from_name), _kv("HELO", h.helo or "—"),
                    _kv("rDNS", h.from_rdns or "—"), _kv("IP", h.from_ip or "—"), _kv(tr("posizione"), info.get("place", "—")),
                    _kv("ASN", f"{info.get('asn', '')} {info.get('org', '')}".strip() or "—"), _kv("PTR", info.get("ptr", "—") or "—")]
            if info.get("cloud"):
                text.append(_kv("cloud", info["cloud"]))
            if info.get("reputation"):
                text.append(_kv(tr("reputazione"), info["reputation"]))
            text += ["", _kv(tr("a"), h.by_host), _kv(tr("protocollo"), h.protocol or "—"), _kv("TLS", h.tls or "—"),
                     _kv("id", h.id or "—"), _kv(tr("per"), h.for_addr or "—"), _kv("software", h.software or "—"),
                     _kv(tr("data"), h.date_raw or "—"), _kv(tr("ritardo"), fmt_delay(h.delay))]
            if h.envelope_from:
                text.append(_kv("envelope", h.envelope_from))
            if h.notes:
                text += ["", tr("NOTE")] + [f"• {tr(n)}" for n in h.notes]
            text += ["", "RECEIVED", h.raw]
            n = next((x for x in rep.nodes if x.ip and x.ip == h.from_ip), None)
            if n is not None:
                self.map.selected = None
        elif key == "headers":
            text = [obj[0], "", obj[1]]
        elif key == "links":
            ln = obj
            info = rep.link_hosts.get(ln.host, {})
            text = [tr("LINK"), "", ln.url, "", _kv(tr("testo"), ln.text or "—"), _kv(tr("origine"), ln.source),
                    _kv("host", ln.host), _kv(tr("dominio"), info.get("org_domain", "")),
                    _kv("IP", ", ".join(ln.ips) or "—")]
            for k2 in ("places", "orgs"):
                if info.get(k2):
                    text.append(_kv(tr("posizione") if k2 == "places" else "org", ", ".join(x for x in info[k2] if x)))
            for k2 in ("reputation", "lookalike", "note"):
                if info.get(k2):
                    text.append(_kv(k2, info[k2]))
            if ln.notes:
                text += ["", tr("NOTE")] + [f"• {tr_parts(n)}" for n in ln.notes]
            text += ["", tr("Il link NON viene aperto: usa urlscan / VirusTotal (pulsanti in alto) per controllarlo.")]
        elif key == "attachments":
            a = obj
            text = [tr("ALLEGATO"), "", a.filename, "", _kv(tr("tipo"), a.content_type), _kv(tr("tipo reale"), a.magic or "—"),
                    _kv(tr("byte"), f"{a.size:,}".replace(",", ".")), _kv("MD5", a.md5), _kv("SHA-1", a.sha1),
                    _kv("SHA-256", a.sha256), _kv("disposition", a.disposition or "—")]
            if a.content_id:
                text.append(_kv("Content-ID", a.content_id))
            if a.notes:
                text += ["", tr("NOTE")] + [f"• {tr_parts(n)}" for n in a.notes]
            if a.inner:
                text += ["", tr("CONTENUTO DELL'ARCHIVIO")] + a.inner[:40]
        elif key == "intel":
            ioc, svc, r = obj
            text = [svc.upper(), "", ioc, "", _kv(tr("esito"), tr(VERDICT_TEXT.get(r.get("verdict"), r.get("verdict", "")))),
                    "", r.get("summary", "")]
            for k2, v in r.items():
                if k2 not in ("verdict", "summary", "url") and v not in (None, "", [], {}):
                    text.append(_kv(k2, v if not isinstance(v, list) else ", ".join(map(str, v[:8]))))
            if r.get("url"):
                text += ["", tr("doppio clic per aprire") + ":", r["url"]]
        else:
            return
        self._set_details("\n".join(str(x) for x in text))

    def _on_double(self, key: str) -> None:
        sel = self.tables[key].selection()
        if not sel or sel[0] not in self.rows[key]:
            return
        obj = self.rows[key][sel[0]]
        if key == "intel" and obj[2].get("url"):
            _open_target(obj[2]["url"])
        elif key == "route":
            self._show_tab("map")

    def _on_map_select(self, link) -> None:
        n = self.map.node_of(link)
        if n is None:
            return
        self._set_details(self._node_text(n))

    def _node_text(self, n) -> str:
        rep = self.report
        i = rep.nodes.index(n) + 1 if n in rep.nodes else 0
        info = rep.ip_info.get(n.ip, {})
        head = f"{tr('SERVER')} {i} · " if i else "IP · "
        text = [head + tr(ROLE.get(n.role, n.role)).upper(), "", n.name, "", _kv("IP", n.ip or (tr(n.ip_note) if getattr(n, "ip_note", "") else "—")),
                _kv(tr("posizione"), n.place or "—"), _kv("ASN", n.asn or "—"), _kv("org", n.org or "—"),
                _kv("PTR", n.rdns or "—")]
        if i:
            text.append(_kv(tr("passaggio"), n.hop or "—"))
        if info.get("geo_source"):
            text.append(_kv(tr("fonte posizione"), info["geo_source"]))
        if info.get("cloud"):
            text.append(_kv("cloud", info["cloud"]))
        if n.reputation:
            text.append(_kv(tr("reputazione"), n.reputation))
        if n.risk:
            text.append(_kv(tr("pericolo"), f"{n.risk}/5 {tr(risk.NAMES[n.risk])}"))
        for svc, r in (rep.intel or {}).get(f"ip:{n.ip}", {}).items():
            text.append(_kv(svc, r.get("summary", "")))
        if n.notes:
            text += ["", tr("NOTE")] + [f"• {x}" for x in n.notes]
        return "\n".join(str(x) for x in text)

    def _on_graph_select(self, node) -> None:
        if node is None or self.report is None:
            return
        info = node.info or {}
        t = info.get("type")
        rep = self.report
        if t == "server":
            idx = info.get("index", 0)
            if 0 <= idx < len(rep.nodes):
                self._set_details(self._node_text(rep.nodes[idx]))
        elif t == "attachment":
            a = rep.content.attachments[info["index"]]
            self._set_details("\n".join([tr("ALLEGATO"), "", a.filename, "", _kv("SHA-256", a.sha256),
                                         _kv(tr("tipo reale"), a.magic or "—")] + [f"• {tr_parts(x)}" for x in a.notes]))
        elif t == "link":
            self._set_details("\n".join([tr("LINK") + " · " + info["domain"], ""] + info.get("urls", [])))
        elif t == "domain":
            d = info["domain"]
            dns = rep.domain_dns.get(d, {})
            lines = [tr("DOMINIO"), "", d, "", _kv(tr("ruolo"), ", ".join(info.get("roles", [])))]
            for k, v in dns.items():
                if v:
                    lines.append(_kv(k, v[0][:120]))
            self._set_details("\n".join(lines))
        elif t == "ip":
            n = next((x for x in rep.extra_nodes if x.ip == info["ip"]), None)
            if n is not None:
                self._set_details(self._node_text(n))
            else:
                self._set_details("\n".join(["IP", "", info["ip"], "", _kv(tr("posizione"), info.get("place") or "—"),
                                             _kv("org", info.get("org") or "—")]))
        else:
            self._set_details(self._summary_details())

    def _toggle_route(self) -> None:
        self.map.show_route = not self.map.show_route
        if self.report is not None:
            self.map.set_route(self.report.nodes, self.report.from_domain or "", self.report.extra_nodes)
        if not self.map.show_route:
            self.map.trace_bar.configure(text="⤳  " + tr("mostra il percorso"))
            self.map.trace_bar.place(relx=0.5, y=12, anchor="n")

    # ---------------------------------------------------------------- azioni su righe
    def _selected(self, key: str):
        sel = self.tables[key].selection()
        return self.rows[key].get(sel[0]) if sel else None

    def _copy_selected(self, key: str) -> None:
        obj = self._selected(key)
        if obj is None:
            return
        text = obj.url if key == "links" else obj.sha256
        self.clipboard_clear()
        self.clipboard_append(text)
        self.log(tr("copiato: {t}", t=text[:80]))

    def _lookup_selected(self, key: str, svc: str) -> None:
        import base64
        import urllib.parse
        obj = self._selected(key)
        if obj is None:
            return self.log(tr("seleziona prima una riga"))
        if key == "links":
            if svc == "vt":
                vid = base64.urlsafe_b64encode(obj.url.encode()).decode().rstrip("=")
                url = f"https://www.virustotal.com/gui/url/{vid}"
            else:
                url = f"https://urlscan.io/search/#{urllib.parse.quote('domain:' + obj.host)}"
        else:
            url = (f"https://www.virustotal.com/gui/file/{obj.sha256}" if svc == "vt"
                   else f"https://bazaar.abuse.ch/sample/{obj.sha256}/")
        _open_target(url)

    def _save_attachment(self) -> None:
        a = self._selected("attachments")
        if a is None:
            return self.log(tr("seleziona prima un allegato"))
        self._save_atts([a])

    def _save_all_attachments(self) -> None:
        if self.report is None or not self.report.content.attachments:
            return self.log(tr("nessun allegato"))
        self._save_atts(self.report.content.attachments)

    def _save_atts(self, atts) -> None:
        from ..report import safe_name
        d = filedialog.askdirectory(title=tr("Cartella dove salvare gli allegati"))
        if not d:
            return
        for a in atts:
            name = safe_name(a.filename, 120)
            if a.notes:                       # file pericolosi: estensione disinnescata, non si aprono con un doppio clic
                name += "_"
            p = os.path.join(d, name)
            k = 1
            while os.path.exists(p):
                p = os.path.join(d, f"{k}-{name}")
                k += 1
            with open(p, "wb") as f:
                f.write(a.data)
            self.log(tr("salvato {p}", p=p) + (tr(" (estensione disinnescata con _ )") if a.notes else ""), "warn" if a.notes else "ok")

    def _show_source(self) -> None:
        if self.source is None:
            return
        from ..loader import as_text
        win = ctk.CTkToplevel(self)
        win.title(f"EmailSnex · {tr('Sorgente')} · {self.source.name}")
        win.geometry("1000x720")
        box = ctk.CTkTextbox(win, font=self.fonts.mono, wrap="none")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        raw = self.source.raw
        box.insert("1.0", as_text(raw[:3_000_000]) + ("\n…" if len(raw) > 3_000_000 else ""))
        box.configure(state="disabled")
        frameless.style_titlebar(win, theme.BG, theme.TEXT_SOFT, theme.BORDER)
        win.after(80, win.lift)

    # ================================================================ servizi esterni
    def _run_intel(self) -> None:
        if self.report is None:
            return self.log(tr("apri prima un'email"))
        if self._intel_running:
            return self.log(tr("interrogazione già in corso…"))
        keys = {k: getattr(self.settings, k, "") for k, *_r in intel.API_SERVICES}
        if not any(v.strip() for v in keys.values()) and not self.settings.intel_free:
            self._show_tab("config")
            return self.log(tr("nessun servizio attivo: inserisci almeno una chiave API in Config"), "warn")
        rep = self.report
        iocs = rep.iocs()
        self._intel_running = True
        self.btn_intel.configure(state="disabled")
        self.log(tr("servizi esterni: {a} IP, {b} domini, {c} URL, {d} hash…", a=len(iocs["ip"]), b=len(iocs["domain"]),
                    c=len(iocs["url"]), d=len(iocs["hash"])))
        resolver = self.analyzer.resolver if self.analyzer else None

        def emit(kind, value, svc, res):
            rep.intel.setdefault(f"{kind}:{value}", {})[svc] = res
            v = res.get("verdict")
            self.log(f"{svc} · {value[:50]} · {res.get('summary', '')[:90]}",
                     "err" if v == "malicious" else "warn" if v == "suspicious" else "")
            self._ui(self._fill_intel)

        def run():
            try:
                from ..dnsq import Resolver
                intel.run(iocs, keys, resolver or Resolver(online=self.settings.online), emit, free=self.settings.intel_free)
            except Exception as e:  # noqa: BLE001
                self.log(tr("errore: {e}", e=e), "err")
            finally:
                self._ui(self._intel_done)
        threading.Thread(target=run, daemon=True).start()

    def _intel_done(self) -> None:
        self._intel_running = False
        self.btn_intel.configure(state="normal")
        if self.report is None:
            return
        from ..indicators import evaluate
        evaluate(self.report)
        self._paint_verdict()
        self._fill_all()
        self.map.set_route(self.report.nodes, self.report.from_domain or "", self.report.extra_nodes)
        nodes, edges = mailgraph.build(self.report)
        self.graph.set_graph(nodes, edges)
        self.log(tr("servizi esterni completati"), "ok")

    # ================================================================ export
    def _show_manual(self) -> None:
        from . import manual
        manual.show(self, self.fonts)

    def _report(self) -> None:
        """Report HTML e PDF (A4, colori chiari, stampato da Edge/Chrome in background) con lo stesso nome,
        poi si apre la cartella dei report."""
        if self.report is None:
            return self.log(tr("apri prima un'email"))
        from ..report import PdfError, write, write_pdf
        rep = self.report
        html_path = write(rep, CAPTURES_DIR)
        self.log(tr("report HTML: {p}", p=html_path), "ok")
        self.btn_pdf.configure(state="disabled")
        self._jobs.add("pdf")
        self.log(tr("creazione del PDF…"))

        def run():
            try:
                p = write_pdf(rep, CAPTURES_DIR, html_path=html_path)
                self.log(tr("report PDF: {p}", p=p), "ok")
            except PdfError as e:
                self.log(tr("PDF non creato: {e}", e=e), "err")
            except Exception as e:  # noqa: BLE001
                self.log(tr("PDF non creato: {e}", e=_describe_error(e)), "err")
            finally:
                self._jobs.discard("pdf")
                self._ui(lambda: self.btn_pdf.configure(state="normal"))
                self._ui(lambda: self._open_dir(CAPTURES_DIR))
        threading.Thread(target=run, daemon=True).start()

    def _export_json(self) -> None:
        if self.report is None:
            return self.log(tr("apri prima un'email"))
        from ..report import write_json
        p = write_json(self.report, CAPTURES_DIR)
        self.log(tr("export JSON: {p}", p=p), "ok")

    def _export_ioc(self) -> None:
        if self.report is None:
            return self.log(tr("apri prima un'email"))
        from ..iocexport import write as write_ioc
        for kind in ("stix", "misp"):
            try:
                self.log(tr("export IOC {k}: {p}", k=kind.upper(), p=write_ioc([self.report], CAPTURES_DIR, kind)), "ok")
            except Exception as e:  # noqa: BLE001
                self.log(tr("export IOC {k} non riuscito: {e}", k=kind.upper(), e=e), "err")

    # ================================================================ confronto fra più email
    def _compare_dialog(self) -> None:
        if self.busy:
            return self.log(tr("operazione già in corso…"))
        paths = filedialog.askopenfilenames(title=tr("Scegli le email da confrontare (almeno due)"), filetypes=FILETYPES,
                                            initialdir=self.settings.last_dir or None)
        paths = list(paths or ())
        if not paths:
            return
        if len(paths) == 1 and os.path.splitext(paths[0])[1].lower() not in (".mbox", ".mbx"):
            return self.log(tr("per il confronto servono almeno due email (o un file mbox)"), "warn")

        self._reset_view(forget_source=True)

        def job():
            from .. import campaign
            self._ui(self._show_state, tr("Confronto in corso…"), theme.WARN)
            an = build_analyzer(self.settings, DATA_DIR, self.ctx.geo, self.ctx.asn, self.ctx.rep, self.ctx.cloud)
            reps = []
            for path in paths:
                idx = [0]
                if os.path.splitext(path)[1].lower() in (".mbox", ".mbx"):
                    try:
                        idx = list(range(min(len(mbox_entries(path)), 200)))
                    except Exception as e:  # noqa: BLE001
                        self.log(tr("mbox non leggibile: {e}", e=e), "err")
                        continue
                for i in idx:
                    try:
                        rep = an.analyze(load(path, i))
                        reps.append(rep)
                        self.log(f"· {os.path.basename(path)}{f' #{i + 1}' if len(idx) > 1 else ''}: "
                                 f"{tr('rischio')} {rep.level}/5 · {(rep.subject or '')[:60]}")
                    except Exception as e:  # noqa: BLE001
                        self.log(f"· {os.path.basename(path)}: {tr('errore: {e}', e=e)}", "err")
            if len(reps) < 2:
                self.log(tr("per il confronto servono almeno due email (o un file mbox)"), "warn")
                self._ui(self._show_state, tr("Confronto non eseguito"), theme.WARN)
                return
            res = campaign.compare(reps)
            path = campaign.write_html(res, CAPTURES_DIR)
            self.log(tr("confronto di {n} email: {p}", n=len(reps), p=path), "ok")
            self._ui(self._compare_result, reps, res, path)
        self._run_bg(job)

    def _compare_result(self, reps, res, path) -> None:
        self._show_state(tr("{n} EMAIL CONFRONTATE", n=len(reps)).capitalize(), theme.ACCENT)
        win = ctk.CTkToplevel(self)
        self._compare_win = win
        win.title(tr("Confronto fra email"))
        win.geometry("980x640")
        win.transient(self)
        box = ctk.CTkFrame(win, fg_color=theme.PANEL, border_width=1, border_color=theme.BORDER, corner_radius=4)
        box.pack(fill="both", expand=True, padx=10, pady=10)
        box.grid_columnconfigure(0, weight=1)
        box.grid_rowconfigure(1, weight=1)
        bar = ctk.CTkFrame(box, fg_color="transparent")
        bar.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 6))
        ctk.CTkLabel(bar, text=tr("{n} EMAIL CONFRONTATE", n=len(reps)), font=self.fonts.title,
                     text_color=theme.TEXT_DIM).pack(side="left")
        from ..iocexport import write as write_ioc

        def export(kind):
            try:
                self.log(tr("export IOC {k}: {p}", k=kind.upper(), p=write_ioc(reps, CAPTURES_DIR, kind)), "ok")
            except Exception as e:  # noqa: BLE001
                self.log(tr("export IOC {k} non riuscito: {e}", k=kind.upper(), e=e), "err")
        for text, cmd in ((tr("Esporta MISP"), lambda: export("misp")), (tr("Esporta STIX"), lambda: export("stix")),
                          (tr("Report HTML"), lambda: _open_target(path))):
            button(bar, text, cmd, height=28).pack(side="right", padx=(6, 0))
        rt = RichText(box, self.fonts)
        rt.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 8))
        rt.clear()
        rt.h(tr("Email"))
        for m in res["emails"]:
            rt.put(f"  #{m['n']:<3}", "k")
            rt.put(f"{m['level']}/5  ", f"r{m['level']}" if isinstance(m.get("level"), int) else "v")
            rt.put(f"{(m.get('subject') or tr('(senza oggetto)'))[:70]}  ", "v")
            rt.put(f"{m.get('from') or ''}\n", "soft")
        rt.line()
        rt.h(tr("Gruppi (probabile stessa campagna)"))
        if res["clusters"]:
            for g in res["clusters"]:
                rt.line("  " + ", ".join(f"#{i}" for i in g), "warn")
        else:
            rt.line(tr("nessun gruppo: le email non condividono abbastanza elementi"), "dim")
        rt.line()
        rt.h(tr("Elementi in comune"))
        if res["shared"]:
            for r in res["shared"][:80]:
                rt.kv(r["label"], f"{str(r['value'])[:110]}   ·   " + ", ".join(f"#{i + 1}" for i in r["emails"]), "v", width=24)
        else:
            rt.line(tr("nessun elemento in comune"), "dim")
        rt.done()

    def _open_dir(self, path: str) -> None:
        os.makedirs(path, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(path)  # type: ignore[attr-defined]
            else:
                import subprocess
                subprocess.Popen(["xdg-open", path])
        except OSError as e:
            self.log(tr("impossibile aprire la cartella: {e}", e=e), "err")

    # ================================================================ helper
    def log(self, msg: str, kind: str = "") -> None:
        self.ui_queue.put(("log", time.strftime("%H:%M:%S") + "  " + str(msg), kind))

    def _ui(self, fn, *args, **kw) -> None:
        self.ui_queue.put(("call", fn, args, kw))

    def _write_log(self, line: str, kind: str) -> None:
        self._log_lines.append((line, kind))
        del self._log_lines[:-500]
        self.console.configure(state="normal")
        self.console.insert("end", line + "\n", kind or None)
        self.console.see("end")
        self.console.configure(state="disabled")
        self.status_label.configure(text=line.split("  ", 1)[-1][:200],
                                    text_color=theme.ERR if kind == "err" else theme.TEXT_SOFT)

    def _set_details(self, text: str) -> None:
        if text == self._details_text:
            return
        self._details_text = text
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def _hint(self, text: str) -> None:
        if text:
            self.hint_label.configure(text=text)
            self.hint_label.grid()
        else:
            self.hint_label.grid_remove()

    def _status(self, key: str, text: str, color: str = theme.TEXT_FAINT) -> None:
        dot, val = self.status_rows[key]
        dot.configure(text_color=color)
        val.configure(text=text)

    def _show_state(self, text: str, color: str) -> None:
        self.state_dot.configure(text_color=color)
        self.state_label.configure(text=text, text_color=color if color != theme.TEXT_FAINT else theme.TEXT_SOFT)

    def _run_bg(self, fn) -> None:
        if self.busy:
            return self.log(tr("operazione già in corso…"))
        self.busy = True

        def wrap():
            try:
                fn()
            except LoadError as e:
                self.log(str(e), "err")
                self._ui(self._show_state, tr("File non leggibile"), theme.ERR)
            except Exception as e:  # noqa: BLE001
                self.log(tr("errore: {e}", e=f"{type(e).__name__}: {e}"), "err")
                traceback.print_exc()
                self._ui(self._show_state, tr("Errore nell'analisi"), theme.ERR)
            finally:
                self.busy = False
        threading.Thread(target=wrap, daemon=True).start()

    def _busy_tick(self) -> None:
        if self.busy or self._intel_running or self._jobs:
            self.busy_bar.grid()
            self.busy_bar.start()
        else:
            self.busy_bar.stop()
            self.busy_bar.grid_remove()
        self.after(150, self._busy_tick)

    def _tick(self) -> None:
        try:
            while True:
                item = self.ui_queue.get_nowait()
                if item[0] == "log":
                    self._write_log(item[1], item[2])
                else:
                    try:
                        item[1](*item[2], **(item[3] if len(item) > 3 else {}))
                    except tk.TclError:
                        pass
        except queue.Empty:
            pass
        self.after(80, self._tick)

    def _tk_exception(self, exc, val, tb) -> None:
        traceback.print_exception(exc, val, tb)
        self._write_log(time.strftime("%H:%M:%S") + "  " + tr("errore interno: {e}", e=f"{exc.__name__}: {val}"), "err")

    # ---------------------------------------------------------------- lingua
    def _set_language(self, name: str) -> None:
        code = next((c for c, n in LANGUAGES.items() if n == name), "it")
        if code == language():
            return
        set_language(code)
        self.settings.language = code
        self.settings.save(CONFIG_FILE)
        self._rebuild()

    def _rebuild(self) -> None:
        """Ricostruisce l'interfaccia nella nuova lingua senza perdere l'email aperta."""
        tab = self.tab
        for w in (getattr(self, "map", None), getattr(self, "graph", None)):
            if w is not None:
                w.active = False
        for w in list(self.winfo_children()):
            try:
                w.destroy()
            except tk.TclError:
                pass
        self._floating, self._float_bars = {}, {}
        self._details_text = None
        self.tab = ""
        self._build()
        old_log, self._log_lines = self._log_lines, []
        for line, kind in old_log:
            self._write_log(line, kind)
        if self.report is not None:
            try:
                from ..indicators import evaluate
                evaluate(self.report)             # titoli e dettagli degli indicatori nella nuova lingua
            except Exception:  # noqa: BLE001
                pass
            self._show_report(self.report)
        self._show_tab(tab if tab in self.pages else "config")
        self.log(tr("lingua: {l}", l=LANGUAGES[language()]))

    def _on_close(self) -> None:
        self.map.active = False
        self.graph.active = False
        self.destroy()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="EmailSnex GUI")
    ap.add_argument("file", nargs="?", help="email da aprire subito (.eml, .msg, .emlx, .mbox, .zip)")
    a = ap.parse_args(argv)
    App(a.file).mainloop()
    return 0
