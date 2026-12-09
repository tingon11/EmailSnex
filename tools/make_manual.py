#!/usr/bin/env python3
# EmailSnex — screenshot del manuale.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Rifà gli screenshot del manuale (docs/manual/<lingua>/*.png), con numeri e frecce.

    python tools/make_manual.py                 # tutte le lingue
    python tools/make_manual.py --lang it,en    # solo alcune
    python tools/make_manual.py --only 05-indicators,07-map   # solo alcuni screenshot, gli altri restano

Niente catture dello schermo intero e niente che disturbi chi lavora:
- su Windows ogni finestra di EmailSnex è resa invisibile (trasparenza 0, i clic passano attraverso, non
  prende il fuoco) e la sua immagine si legge con PrintWindow, cioè dal contenuto della finestra stessa;
- su Linux si usa un display virtuale (Xvfb): `xvfb-run -s "-screen 0 1600x1100x24" python tools/make_manual.py`.

Ogni lingua gira in un processo a parte con una cartella di lavoro temporanea: config.json, le chiavi API e
gli export veri non vengono toccati. Si analizza l'email d'esempio (samples/phishing-esempio.eml) e una sua
copia modificata per il confronto; nessuna richiesta esce dal PC: i risultati dei servizi esterni sono
simulati. Servono i database DB-IP in data/ per città e organizzazioni.
I numeri sulle immagini corrispondono agli elenchi numerati di MANUAL.md.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "manual"
LANGS = ("it", "en", "de", "fr", "es", "nl", "pl", "el", "sq")
W, H = 1400, 1000
SAMPLE = ROOT / "samples" / "phishing-esempio.eml"
MARK = (245, 158, 11)          # ambra: si vede sul tema scuro e non si confonde con i colori del programma
MARK_TEXT = (17, 17, 17)


# ============================================================================ numeri e frecce
def annotate(img, marks):
    """marks: [(numero, (x, y) bersaglio, (dx, dy) posizione del numero rispetto al bersaglio)]."""
    from PIL import ImageDraw, ImageFont
    img = img.convert("RGB")
    d = ImageDraw.Draw(img)
    font = None
    for name in ("arialbd.ttf", "segoeuib.ttf", "DejaVuSans-Bold.ttf"):
        try:
            font = ImageFont.truetype(name, 15)
            break
        except OSError:
            continue
    font = font or ImageFont.load_default()
    r = 13
    for num, (tx, ty), (dx, dy) in marks:
        bx = min(max(tx + dx, r + 2), img.width - r - 3)
        by = min(max(ty + dy, r + 2), img.height - r - 3)
        dist = math.hypot(tx - bx, ty - by)
        if dist > r + 6:
            ux, uy = (tx - bx) / dist, (ty - by) / dist
            sx, sy = bx + ux * r, by + uy * r
            ex, ey = tx - ux * 2, ty - uy * 2
            for width, col in ((6, (0, 0, 0)), (3, MARK)):
                d.line((sx, sy, ex, ey), fill=col, width=width)
            ah, aw = 11, 6
            px, py = -uy, ux
            left = (ex - ux * ah + px * aw, ey - uy * ah + py * aw)
            right = (ex - ux * ah - px * aw, ey - uy * ah - py * aw)
            d.polygon([(ex, ey), left, right], fill=MARK, outline=(0, 0, 0))
        d.ellipse((bx - r - 1, by - r - 1, bx + r + 1, by + r + 1), fill=(0, 0, 0))
        d.ellipse((bx - r, by - r, bx + r, by + r), fill=MARK)
        text = str(num)
        tb = d.textbbox((0, 0), text, font=font)
        d.text((bx - (tb[2] - tb[0]) / 2 - tb[0], by - (tb[3] - tb[1]) / 2 - tb[1]), text, fill=MARK_TEXT, font=font)
    return img


def save_png(img, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").quantize(colors=256, method=2, dither=0).save(path, optimize=True)


# ============================================================================ finestre invisibili e cattura
if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    u32, g32 = ctypes.windll.user32, ctypes.windll.gdi32

    class _BIH(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("a", wintypes.LONG), ("b", wintypes.LONG), ("c", wintypes.DWORD),
                    ("d", wintypes.DWORD)]


def _hwnd(win) -> int:
    return u32.GetParent(win.winfo_id()) or win.winfo_id()


def make_invisible(win) -> None:
    """Windows: trasparenza 0, clic che passano attraverso, mai il fuoco. Altrove (Xvfb) non serve."""
    if os.name != "nt":
        return
    try:
        win.attributes("-alpha", 0.0)
        win.update_idletasks()
        hwnd = _hwnd(win)
        ex = u32.GetWindowLongW(hwnd, -20)
        u32.SetWindowLongW(hwnd, -20, ex | 0x00080000 | 0x00000020 | 0x08000000)   # LAYERED, TRANSPARENT, NOACTIVATE
    except Exception:  # noqa: BLE001
        pass


def capture(win):
    """Immagine della sola finestra. Windows: PrintWindow; X11: il riquadro della finestra sul display virtuale."""
    from PIL import Image
    win.update()
    if os.name != "nt":
        from PIL import ImageGrab
        x, y, w, h = win.winfo_rootx(), win.winfo_rooty(), win.winfo_width(), win.winfo_height()
        return ImageGrab.grab(bbox=(x, y, x + w, y + h), xdisplay=os.environ.get("DISPLAY"))
    hwnd = _hwnd(win)
    r = wintypes.RECT()
    u32.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    hdc = u32.GetWindowDC(hwnd)
    mem = g32.CreateCompatibleDC(hdc)
    bmp = g32.CreateCompatibleBitmap(hdc, w, h)
    old = g32.SelectObject(mem, bmp)
    u32.PrintWindow(hwnd, mem, 2)                 # PW_RENDERFULLCONTENT
    bih = _BIH(ctypes.sizeof(_BIH), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(w * h * 4)
    g32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(bih), 0)
    g32.SelectObject(mem, old)
    g32.DeleteObject(bmp)
    g32.DeleteDC(mem)
    u32.ReleaseDC(hwnd, hdc)
    img = Image.frombuffer("RGB", (w, h), buf, "raw", "BGRX", 0, 1).copy()
    # la finestra senza cornice di Windows ha lo stesso rettangolo del contenuto: si allinea a winfo_root*
    ox, oy = win.winfo_rootx() - r.left, win.winfo_rooty() - r.top
    if (ox, oy) != (0, 0) and 0 <= ox < w and 0 <= oy < h:
        img = img.crop((ox, oy, ox + win.winfo_width(), oy + win.winfo_height()))
    return img


# ============================================================================ processo di una lingua
def child(lang: str, only: set[str]) -> None:
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    work = Path(tempfile.mkdtemp(prefix="emailsnex-manual-"))
    import mailsnex.paths as P
    P.CONFIG_FILE = str(work / "config.json")
    P.CAPTURES_DIR = str(work / "captures")
    json.dump({"language": "", "terms_accepted": "", "online": False, "auto_intel": False, "intel_free": True,
               "map_dark": True}, open(P.CONFIG_FILE, "w"))
    sample = work / "phishing-esempio.eml"
    shutil.copy(SAMPLE, sample)
    # seconda email per il confronto: stessa campagna, altro destinatario e altro oggetto
    raw = SAMPLE.read_bytes()
    raw = raw.replace(b"mario.rossi@example.it", b"giulia.bianchi@example.it").replace(
        b"20241104093001.4711@WIN-7QK2L", b"20241104093544.4712@WIN-7QK2L")
    (work / "phishing-esempio-2.eml").write_bytes(raw)

    from mailsnex.gui import frameless
    if os.name != "nt":
        frameless.make_frameless = lambda *a, **k: True          # su X11 si disegnano i pulsanti della finestra
    import tkinter as tk
    import customtkinter as ctk
    from mailsnex.gui import app as A
    from mailsnex.gui import theme
    from mailsnex.i18n import tr

    lang_dir = OUT / lang
    shots: list[str] = []

    class Shot:
        """Una finestra da fotografare e i punti da numerare, calcolati dalla posizione dei widget."""

        def __init__(self, win):
            self.win, self.marks = win, []

        def box(self, w):
            w.update_idletasks()
            return (w.winfo_rootx() - self.win.winfo_rootx(), w.winfo_rooty() - self.win.winfo_rooty(),
                    w.winfo_width(), w.winfo_height())

        def at(self, w, side="r", inset=4):
            x, y, ww, hh = self.box(w)
            return {"r": (x + ww - inset, y + hh // 2), "l": (x + inset, y + hh // 2), "t": (x + ww // 2, y + inset),
                    "b": (x + ww // 2, y + hh - inset), "c": (x + ww // 2, y + hh // 2),
                    "tl": (x + inset + 10, y + inset + 6), "tr": (x + ww - inset - 10, y + inset + 6)}[side]

        def add(self, n, w, side="r", d=(44, 0), inset=4):
            if w is None:
                return
            self.marks.append((n, self.at(w, side, inset), d))

        def point(self, n, xy, d=(44, 0)):
            if xy is not None:
                self.marks.append((n, xy, d))

        def card(self, n, w, d=(40, 0)):
            """Numero accanto al titolo del riquadro che contiene il widget (Dettagli, Log…)."""
            c = w
            while c is not None and not hasattr(c, "title_label"):
                c = c.master
            self.add(n, c.title_label if c is not None else w, "r", d=d, inset=0)

        def label_end(self, n, w, d=(40, 0)):
            """Numero subito dopo la scritta di un interruttore o di un'etichetta (non a fine riga)."""
            inner = getattr(w, "_text_label", None) or getattr(w, "_label", None) or w
            inner.update_idletasks()
            x, y, _w, h = self.box(inner)
            try:
                width = inner.winfo_reqwidth()
            except tk.TclError:
                width = _w
            self.point(n, (x + min(width, _w) + 2, y + h // 2), d=d)

        def badge(self, n, w, dx=-36):
            x, y, ww, hh = self.box(w)
            self.point(n, (x + ww + dx, y + hh // 2), d=(0, 0))

        def canvas_text(self, canvas, needle):
            for item in canvas.find_all():
                try:
                    t = canvas.itemcget(item, "text")
                except tk.TclError:
                    continue
                if t and needle in t:
                    bb = canvas.bbox(item)
                    x, y, _w, _h = self.box(canvas)
                    return (x + bb[0], y + (bb[1] + bb[3]) // 2)
            return None

        def below(self, tree):
            """Spostamento verticale per mettere i numeri sotto le righe di una tabella corta."""
            n = len(tree.get_children())
            return min(420, 27 * n + 40)

        def text(self, rt, needle, d=(44, 0), nth=0, end=False, regexp=False):
            """Punto di una scritta dentro un testo formattato (RichText / CTkTextbox)."""
            t = getattr(rt, "_textbox", rt)
            idx, start = None, "1.0"
            for _ in range(nth + 1):
                idx = t.search(needle, start, "end", nocase=True, regexp=regexp)
                if not idx:
                    return None
                start = f"{idx}+1c"
            t.see(idx)
            t.update_idletasks()
            bb = t.bbox(f"{idx}+{len(needle)}c" if end and not regexp else idx)
            if not bb:
                return None
            x, y, _w, _h = self.box(t)
            return (x + bb[0] + (0 if end else -2), y + bb[1] + bb[3] // 2)

        def cell(self, tree, row=0, col="#1", side="l"):
            items = tree.get_children()
            if not items:
                return None
            bb = tree.bbox(items[min(row, len(items) - 1)], col)
            if not bb:
                return None
            x, y, _w, _h = self.box(tree)
            return (x + bb[0] + (6 if side == "l" else bb[2] - 6), y + bb[1] + bb[3] // 2)

        def save(self, name):
            if only and name not in only:
                return
            pump(6)
            img = capture(self.win)
            save_png(annotate(img, self.marks), lang_dir / f"{name}.png")
            shots.append(name)

    def pump(n=10, dt=0.04):
        for _ in range(n):
            try:
                app.update()
            except tk.TclError:
                return
            time.sleep(dt)

    def toplevels():
        return [w for w in app.winfo_children() if isinstance(w, tk.Toplevel)]

    def walk(w):
        yield w
        for c in w.winfo_children():
            yield from walk(c)

    def find(root, text, kind=None, exact=False):
        """Primo widget (pulsante, etichetta, interruttore…) che mostra questo testo."""
        for w in walk(root):
            if kind is not None and not isinstance(w, kind):
                continue
            try:
                t = w.cget("text")
            except (tk.TclError, ValueError, AttributeError):
                continue
            if isinstance(t, str) and t and ((t.strip() == text) if exact else (text in t)):
                return w
        return None

    def wait(cond, n=400):
        for _ in range(n):
            pump(1)
            if cond():
                return True
        return False

    # ------------------------------------------------------------------ 1-2: lingua e termini
    app = A.App(str(sample))
    make_invisible(app)
    wait(lambda: toplevels(), 100)
    wel = toplevels()[0]
    make_invisible(wel)
    pump(20)
    s = Shot(wel)
    grid_btn = find(wel, "Italiano", ctk.CTkButton)
    s.add(1, grid_btn, "l", d=(-60, -40))
    s.save("01-language")
    wel._pick_language(lang)
    pump(20)
    s = Shot(wel)
    s.add(1, wel.text, "tr", d=(30, 40), inset=30)
    s.add(2, wel.btn_ok, "t", d=(0, -46))
    no_btn = [b for b in wel.btn_ok.master.winfo_children() if isinstance(b, ctk.CTkButton) and b is not wel.btn_ok]
    s.add(3, no_btn[0] if no_btn else None, "t", d=(0, -46))
    s.save("02-terms")
    wel._accept_ready = True
    wel._accept()
    pump(10)
    app.geometry(f"{W}x{H}+0+0")
    make_invisible(app)
    wait(lambda: getattr(app, "report", None) is not None and not app.busy)
    pump(30)

    # simulazione dei servizi esterni (nessuna richiesta esce dal PC)
    rep = app.report
    rep.intel.update({
        "domain:paypa1-secure.com": {
            "RDAP": {"verdict": "suspicious", "created": "2024-11-01T08:12:00Z", "age_days": 3,
                     "summary": tr("registrato il {a} ({b} giorni fa)", a="2024-11-01", b=3) + " · NameSilo, LLC"},
            "VirusTotal": {"verdict": "malicious",
                           "summary": tr("{a}/{b} motori la segnalano come malevola", a=9, b=94)}},
        "ip:185.220.101.4": {
            "DNSBL": {"verdict": "malicious", "summary": tr("in lista: {a}", a="Spamhaus ZEN (XBL), SORBS")},
            "AbuseIPDB": {"verdict": "malicious",
                          "summary": tr("fiducia di abuso {a}% · {b} segnalazioni (90 gg)", a=100, b=1532)}},
        "url:http://paypal.com.login-verify.srv-notify.top/signin?id=8812": {
            "Safe Browsing": {"verdict": "malicious", "summary": "Safe Browsing: SOCIAL_ENGINEERING"},
            "urlscan.io": {"verdict": "suspicious", "summary": tr("{a} scansioni", a=4) + tr(", {a} malevole", a=3)}},
        "domain:bit.ly": {"VirusTotal": {"verdict": "clean",
                                         "summary": tr("{a}/{b} motori la segnalano come malevola", a=0, b=94)}},
    })
    app._intel_done()
    pump(20)

    # ------------------------------------------------------------------ 3: la finestra principale
    app._show_tab("indicators")
    pump(10)
    tree = app.tables["indicators"]
    first = tree.get_children()
    if first:
        tree.selection_set(first[0])
        app._on_select("indicators")
    pump(10)
    s = Shot(app)
    side_open = find(app, tr("Apri email…"), ctk.CTkButton)
    s.add(1, side_open, "r", d=(28, 0))
    s.add(2, find(app, tr("Incolla header…"), ctk.CTkButton), "r", d=(28, 0))
    s.add(3, app.btn_reanalyze, "r", d=(28, 0))
    s.add(4, find(app, tr("Confronta email…"), ctk.CTkButton), "r", d=(28, 0))
    s.add(5, app.btn_intel, "r", d=(28, 0))
    s.add(6, app.btn_pdf, "r", d=(28, 0))
    s.label_end(7, app.sw_online)
    s.add(8, app.status_rows["SPF"][1].master, "r", d=(28, 0))
    s.add(9, app.file_label.master, "r", d=(40, 0), inset=2)
    s.add(10, find(app, tr("Manuale"), ctk.CTkButton), "b", d=(0, 40))
    s.add(11, app.state_label, "b", d=(0, 40))
    s.badge(12, app.c_risk)
    s.add(13, app.tabbar._tabs["headers"]["box"], "b", d=(0, 34), inset=2)
    s.card(14, app.details)
    s.card(15, app.console)
    s.label_end(16, app.status_label)
    s.save("03-main")

    # ------------------------------------------------------------------ 4: riepilogo
    app._show_tab("summary")
    pump(10)
    s = Shot(app)
    rt = app.rt_summary
    s.point(1, s.text(rt, "5/5"), d=(-40, 0))
    s.point(2, s.text(rt, "0 = 0"), d=(0, -30))
    s.point(3, s.text(rt, tr("Mittente e destinatari")), d=(-40, 0))
    s.point(4, s.text(rt, "assistenza.paypal@gmail.com", end=True), d=(50, 0))
    s.point(5, s.text(rt, tr("Autenticazione"), nth=0), d=(-40, 0))
    s.save("04-summary")

    # ------------------------------------------------------------------ 5: indicatori
    app._show_tab("indicators")
    pump(10)
    s = Shot(app)
    tree = app.tables["indicators"]
    s.point(1, s.cell(tree, 0, "#1", "l"), d=(-4, 52))
    s.point(2, s.cell(tree, 1, "#2", "l"), d=(30, 50))
    s.point(3, s.cell(tree, 2, "#3", "l"), d=(60, 50))
    s.point(4, s.cell(tree, 3, "#4", "l"), d=(60, 50))
    s.card(5, app.details)
    s.save("05-indicators")

    # ------------------------------------------------------------------ 6: percorso
    app._show_tab("route")
    pump(10)
    tree = app.tables["route"]
    kids = tree.get_children()
    if len(kids) > 1:
        tree.selection_set(kids[1])
        app._on_select("route")
    pump(8)
    s = Shot(app)
    dy = s.below(tree)
    s.point(1, s.cell(tree, 0, "#1", "l"), d=(0, dy))
    s.point(2, s.cell(tree, 1, "#3", "l"), d=(30, dy - 27))
    s.point(3, s.cell(tree, 1, "#4", "l"), d=(30, dy - 27))
    s.point(4, s.cell(tree, 1, "#9", "r"), d=(-10, dy - 27))
    s.card(5, app.details)
    s.save("06-route")

    # ------------------------------------------------------------------ 7: mappa
    app._show_tab("map")
    pump(30)
    s = Shot(app)
    s.add(1, app.map.legend, "r", d=(40, 30), inset=2)
    s.add(2, app.map.trace_bar, "b", d=(30, 40), inset=2)
    s.add(3, app.map.detach_btn, "l", d=(-40, 0), inset=2)
    s.add(4, app.map.heat_btn, "l", d=(-40, 0), inset=2)
    s.point(5, s.canvas_text(app.map.canvas, "srv1.hosting"), d=(-40, 40))
    s.card(6, app.details)
    s.save("07-map")

    # ------------------------------------------------------------------ 8: grafo
    app._show_tab("graph")
    pump(40)
    s = Shot(app)
    s.add(1, app.graph.legend, "r", d=(40, 0), inset=2)
    s.add(2, app.graph.tools, "l", d=(-40, 0), inset=2)
    lay = find(app.graph, tr("Gerarchico"), ctk.CTkButton)
    s.add(3, lay, "r", d=(150, 0), inset=2)
    s.card(4, app.details)
    s.save("08-graph")

    # ------------------------------------------------------------------ 9: autenticazione
    app._show_tab("auth")
    pump(10)
    s = Shot(app)
    rt = app.rt_auth
    for i, key in enumerate(("SPF", "DKIM", "DMARC", "ARC"), 1):
        s.point(i, s.text(rt, "^" + key + " ", regexp=True), d=(-40, 0))
    s.save("09-auth")

    # ------------------------------------------------------------------ 10: header
    app._show_tab("headers")
    pump(10)
    tree = app.tables["headers"]
    kids = tree.get_children()
    if kids:
        tree.selection_set(kids[min(2, len(kids) - 1)])
        app._on_select("headers")
    pump(8)
    s = Shot(app)
    for n, col, dx in ((1, "#1", 80), (2, "#2", 90)):
        c = s.cell(tree, 0, col, "l")
        s.point(n, c and (c[0] + 30, c[1] - 27), d=(dx, 0))
    s.add(3, app.hdr_search, "b", d=(0, 40), inset=2)
    s.add(4, find(app.pages["headers"], tr("Sorgente completa"), ctk.CTkButton), "b", d=(-20, 40), inset=2)
    s.card(5, app.details)
    s.save("10-headers")

    # ------------------------------------------------------------------ 11: link
    app._show_tab("links")
    pump(10)
    tree = app.tables["links"]
    kids = tree.get_children()
    if kids:
        tree.selection_set(kids[0])
        app._on_select("links")
    pump(8)
    s = Shot(app)
    dy = s.below(tree)
    s.point(1, s.cell(tree, 0, "#1", "l"), d=(20, dy))
    s.point(2, s.cell(tree, 0, "#2", "l"), d=(40, dy))
    s.point(3, s.cell(tree, 0, "#5", "l"), d=(40, dy))
    s.add(4, find(app.pages["links"], "VirusTotal ↗", ctk.CTkButton), "b", d=(-30, 40), inset=2)
    s.card(5, app.details)
    s.save("11-links")

    # ------------------------------------------------------------------ 12: allegati
    app._show_tab("attachments")
    pump(10)
    tree = app.tables["attachments"]
    kids = tree.get_children()
    if kids:
        tree.selection_set(kids[0])
        app._on_select("attachments")
    pump(8)
    s = Shot(app)
    dy = s.below(tree)
    s.point(1, s.cell(tree, 0, "#1", "l"), d=(20, dy))
    s.point(2, s.cell(tree, 0, "#3", "l"), d=(30, dy))
    s.point(3, s.cell(tree, 0, "#5", "l"), d=(30, dy))
    s.add(4, find(app.pages["attachments"], "MalwareBazaar ↗", ctk.CTkButton), "b", d=(-30, 40), inset=2)
    s.add(5, find(app.pages["attachments"], tr("Salva…"), ctk.CTkButton), "b", d=(0, 40), inset=2)
    s.card(6, app.details)
    s.save("12-attachments")

    # ------------------------------------------------------------------ 13: approfondimento
    app._show_tab("deep")
    pump(10)
    s = Shot(app)
    rt = app.rt_deep
    s.point(1, s.text(rt, tr("Allegati in profondità")), d=(-40, 0))
    s.point(2, s.text(rt, tr("Firme DKIM e catena ARC")), d=(-40, 0))
    s.point(3, s.text(rt, tr("Cronologia")), d=(-40, 0))
    s.point(4, s.text(rt, tr("Età dei domini e certificati")), d=(-40, 0))
    s.save("13-deep")

    # ------------------------------------------------------------------ 14: servizi esterni
    app._show_tab("intel")
    pump(10)
    s = Shot(app)
    tree = app.tables["intel"]
    dy = s.below(tree)
    s.point(1, s.cell(tree, 0, "#1", "l"), d=(30, dy))
    s.point(2, s.cell(tree, 0, "#2", "l"), d=(30, dy))
    s.point(3, s.cell(tree, 0, "#3", "l"), d=(30, dy))
    s.point(4, s.cell(tree, 0, "#4", "l"), d=(60, dy))
    s.add(5, find(app.pages["intel"], tr("Interroga ora"), ctk.CTkButton), "b", d=(-30, 40), inset=2)
    s.save("14-intel")

    # ------------------------------------------------------------------ 15: DNS
    app._show_tab("dns")
    pump(10)
    s = Shot(app)
    s.add(1, app.rt_dns, "tl", d=(30, 40), inset=8)
    s.label_end(2, app.sw_online)
    s.save("15-dns")

    # ------------------------------------------------------------------ 16-17: config
    app._show_tab("config")
    pump(10)
    page = app.pages["config"]
    s = Shot(app)
    s.add(1, find(page, tr("Scarica / aggiorna"), ctk.CTkButton, exact=True), "b", d=(0, 40), inset=2)
    s.add(2, find(page, tr("Scarica mappa"), ctk.CTkButton), "b", d=(0, 40), inset=2)
    s.add(3, app.sw_dark, "l", d=(-40, 0), inset=6)
    s.add(4, find(page, tr("Scarica / aggiorna liste"), ctk.CTkButton), "b", d=(0, 40), inset=2)
    s.add(5, find(page, tr("Salva"), ctk.CTkButton, exact=True), "r", d=(40, 0), inset=2)
    s.save("16-config")
    page._parent_canvas.yview_moveto(1.0)
    pump(10)
    s = Shot(app)
    s.add(1, find(page, tr("Registrati") + " ↗", ctk.CTkButton), "l", d=(-40, 0), inset=2)
    s.add(2, find(page, tr("Salva chiavi"), ctk.CTkButton), "r", d=(40, 0), inset=2)
    s.add(3, app.lang_menu, "b", d=(0, 34), inset=2)
    s.add(4, find(page, tr("Termini d'uso"), ctk.CTkButton), "b", d=(0, 34), inset=2)
    s.add(5, find(page, tr("Controlla aggiornamenti"), ctk.CTkButton), "r", d=(40, 0), inset=2)
    s.save("17-config-2")
    page._parent_canvas.yview_moveto(0.0)

    # ------------------------------------------------------------------ 18: incolla header
    before = set(toplevels())
    app._paste_dialog()
    pump(10)
    win = [w for w in toplevels() if w not in before][0]
    make_invisible(win)
    win.geometry("760x560+60+60")
    pump(10)
    tb = [w for w in walk(win) if isinstance(w, ctk.CTkTextbox)][0]
    tb.insert("1.0", "\n".join(SAMPLE.read_text(encoding="utf-8", errors="replace").splitlines()[:24]))
    pump(5)
    s = Shot(win)
    s.add(1, find(win, tr("Gmail: ⋮ → Mostra originale")[:12]), "b", d=(80, 30), inset=2)
    s.add(2, tb, "tr", d=(-30, 40), inset=40)
    s.add(3, find(win, tr("Analizza"), ctk.CTkButton, exact=True), "t", d=(0, -40), inset=2)
    s.add(4, find(win, tr("Annulla"), ctk.CTkButton, exact=True), "t", d=(0, -40), inset=2)
    s.save("18-paste")
    win.destroy()

    # ------------------------------------------------------------------ 19: confronto
    from mailsnex import campaign
    from mailsnex.loader import load
    an = app.analyzer
    reps = [an.analyze(load(str(p))) for p in (sample, work / "phishing-esempio-2.eml")]
    res = campaign.compare(reps)
    path = campaign.write_html(res, P.CAPTURES_DIR)
    app._compare_result(reps, res, path)
    pump(10)
    win = app._compare_win
    make_invisible(win)
    win.geometry("980x640+60+60")
    pump(10)
    s = Shot(win)
    rt = [w for w in walk(win) if isinstance(w, ctk.CTkTextbox)][0]
    s.point(1, s.text(rt, "#1"), d=(-30, 0))
    s.point(2, s.text(rt, tr("Gruppi (probabile stessa campagna)")), d=(-40, 0))
    s.point(3, s.text(rt, tr("Elementi in comune")), d=(-40, 0))
    s.add(4, find(win, tr("Report HTML"), ctk.CTkButton), "b", d=(0, 40), inset=2)
    s.add(5, find(win, tr("Esporta MISP"), ctk.CTkButton), "b", d=(0, 40), inset=2)
    s.save("19-compare")
    win.destroy()

    # ------------------------------------------------------------------ 20: informazioni
    from mailsnex.gui import about
    win = about.show(app, app.fonts)
    make_invisible(win)
    pump(20)
    s = Shot(win)
    s.save("20-about")
    win.destroy()

    # ------------------------------------------------------------------ 21: il manuale (dopo le altre immagini)
    from mailsnex.gui import manual
    md = lang_dir / "MANUAL.md"
    if md.is_file():
        win = manual.open_manual(app, str(md))
        make_invisible(win)
        win.geometry("1180x820+40+40")
        pump(40)
        win.search.insert(0, "DMARC")
        win.find("DMARC")
        pump(10)
        s = Shot(win)
        s.add(1, win.search, "r", d=(40, 0), inset=4)
        s.add(2, win.toc, "tr", d=(40, 30), inset=30)
        hit = win._hits[win._hit_i][0] if win._hits else None
        if hit:
            bb = win.text.bbox(hit)
            if bb:
                x, y, _w, _h = s.box(win.text)
                s.point(3, (x + bb[0] + bb[2] // 2, y + bb[1] + bb[3]), d=(30, 44))
        s.save("21-manual")
        win.close()

    print(lang, "·", len(shots), "immagini:", ", ".join(shots), flush=True)
    try:
        app.destroy()
    except tk.TclError:
        pass
    shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lang", default=",".join(LANGS))
    ap.add_argument("--only", default="")
    ap.add_argument("--child", default="")
    a = ap.parse_args()
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    if a.child:
        child(a.child, only)
        return 0
    rc = 0
    for lang in [x.strip() for x in a.lang.split(",") if x.strip()]:
        cmd = [sys.executable, __file__, "--child", lang] + (["--only", a.only] if a.only else [])
        r = subprocess.run(cmd, cwd=ROOT)
        rc = rc or r.returncode
    return rc


if __name__ == "__main__":
    sys.exit(main())
