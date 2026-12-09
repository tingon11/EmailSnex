# EmailSnex — report dell'analisi.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Report di un'analisi in un unico file HTML, senza dipendenze e senza collegamenti esterni:
si apre con qualunque browser, si può archiviare o allegare e si stampa in PDF dal browser
(Stampa → Salva come PDF: in stampa passa da solo ai colori chiari). Stesso stile dei report di
PCSnex e DroidSnex.

Contiene: riepilogo e livello di pericolosità, indicatori con i motivi, autenticazione, percorso
fra i server con i ritardi, mappa del percorso, IP, DNS del dominio, link, allegati con hash,
risultati dei servizi esterni e tutti gli header.

    path = report.write(rep, out_dir)
    path = export.write_json(rep, out_dir)
"""
from __future__ import annotations

import html
import json
import math
import os
import re
import time

from . import __version__, risk
from .i18n import language, tr, tr_parts
from .received import fmt_delay

WORLD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gui", "assets", "world.json")
MAP_W, MAP_H = 1000, 470
LAT_TOP, LAT_BOTTOM = 84.0, -58.0
RESULT_CLASS = {"pass": "ok", "fail": "err", "softfail": "warn", "neutral": "warn", "none": "dim", "permerror": "err",
                "temperror": "warn", "—": "dim"}
VERDICT_CLASS = {"malicious": "err", "suspicious": "warn", "clean": "ok", "unknown": "dim", "error": "dim"}


def _e(x) -> str:
    return html.escape(str(x if x is not None else ""))


def _xy(lat: float, lon: float) -> tuple[float, float]:
    x = (lon + 180.0) / 360.0 * MAP_W
    y = (LAT_TOP - max(LAT_BOTTOM, min(LAT_TOP, lat))) / (LAT_TOP - LAT_BOTTOM) * MAP_H
    return round(x, 1), round(y, 1)


def _world() -> tuple[list, list]:
    try:
        with open(WORLD_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return d["rings"], d.get("iso") or [""] * len(d["rings"])
    except (OSError, ValueError, KeyError):
        return [], []


def map_svg(rep) -> str:
    rings, iso = _world()
    located = [n for n in rep.nodes if n.lat is not None and n.lon is not None]
    others = [n for n in getattr(rep, "extra_nodes", []) if n.lat is not None and n.lon is not None]
    if not rings or not (located or others):
        return ""
    countries = {n.country.upper() for n in located + others if n.country}
    out = [f'<svg class="map" viewBox="0 0 {MAP_W} {MAP_H}" xmlns="http://www.w3.org/2000/svg" role="img">',
           f'<rect width="{MAP_W}" height="{MAP_H}" class="sea"/>']
    for pts, code in zip(rings, iso):
        d = "M" + " L".join(f"{x},{y}" for x, y in (_xy(pts[i + 1], pts[i]) for i in range(0, len(pts) - 1, 2))) + "Z"
        out.append(f'<path d="{d}" class="land{" h3" if code in countries else ""}"/>')
    pts = [_xy(n.lat, n.lon) for n in located]
    for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
        if (x1, y1) == (x2, y2):
            continue
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2 - min(60, math.hypot(x2 - x1, y2 - y1) * 0.18)
        out.append(f'<path d="M{x1},{y1} Q{mx:.1f},{my:.1f} {x2},{y2}" class="route"/>')
    seen: dict[tuple, int] = {}
    for i, (n, (x, y)) in enumerate(zip(located, pts), 1):
        k = seen.get((x, y), 0)
        seen[(x, y)] = k + 1
        col = risk.color_of(n.risk) if n.risk else ("#7b95dd" if n.role != "recipient" else "#34d399")
        out.append(f'<circle cx="{x}" cy="{y}" r="4" fill="{col}" class="dot"><title>{i}. {_e(n.name)} {_e(n.ip)} · '
                   f'{_e(n.place)}</title></circle>')
        out.append(f'<text x="{x + 6}" y="{y - 5 - 10 * k}" class="hopn">{i}</text>')
    for n in others:                         # IP dei link e altri IP degli header: punti senza linea
        x, y = _xy(n.lat, n.lon)
        col = risk.color_of(n.risk) if n.risk else (LINK_COLOR if n.role == "link" else HEADER_COLOR)
        kind = "link" if n.role == "link" else "header"
        out.append(f'<rect x="{x - 3.5}" y="{y - 3.5}" width="7" height="7" fill="{col}" class="dot" '
                   f'transform="rotate(45 {x} {y})"><title>{kind} · {_e(n.name)} {_e(n.ip)} · {_e(n.place)}</title></rect>')
    out.append("</svg>")
    return "".join(out)


def _glyph_svg(kind: str, x: float, y: float, r: float, ink: str) -> str:
    """Le stesse icone a linee del grafo della GUI (GraphView._draw_glyph), in SVG."""
    lw = max(1.0, r / 14)
    st = f'fill="none" stroke="{ink}" stroke-width="{lw:.2f}" stroke-linejoin="round" stroke-linecap="round"'
    if kind == "phone":                          # l'email: una busta
        w, h = r * 1.15, r * 0.78
        x0, y0 = x - w / 2, y - h / 2
        return (f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{w:.1f}" height="{h:.1f}" {st}/>'
                f'<polyline points="{x0:.1f},{y0:.1f} {x:.1f},{y0 + h * 0.55:.1f} {x0 + w:.1f},{y0:.1f}" {st}/>')
    if kind == "server":                         # server di posta: rack con due cassetti
        w, h = r * 0.95, r * 1.0
        x0, y0 = x - w / 2, y - h / 2
        o = []
        for k in range(2):
            yy = y0 + k * h / 2
            o.append(f'<rect x="{x0:.1f}" y="{yy + lw:.1f}" width="{w:.1f}" height="{h / 2 - 2 * lw:.1f}" {st}/>'
                     f'<circle cx="{x0 + w * 0.72 + lw * 1.5:.1f}" cy="{yy + h / 4:.1f}" r="{lw * 1.5:.1f}" fill="{ink}"/>'
                     f'<line x1="{x0 + w * 0.15:.1f}" y1="{yy + h / 4:.1f}" x2="{x0 + w * 0.5:.1f}" y2="{yy + h / 4:.1f}" {st}/>')
        return "".join(o)
    if kind == "file":                           # allegato: foglio con l'angolo piegato
        w, h = r * 0.8, r * 1.05
        x0, y0 = x - w / 2, y - h / 2
        f = w * 0.32
        o = [f'<polygon points="{x0:.1f},{y0:.1f} {x0 + w - f:.1f},{y0:.1f} {x0 + w:.1f},{y0 + f:.1f} {x0 + w:.1f},{y0 + h:.1f} '
             f'{x0:.1f},{y0 + h:.1f}" {st}/>',
             f'<polyline points="{x0 + w - f:.1f},{y0:.1f} {x0 + w - f:.1f},{y0 + f:.1f} {x0 + w:.1f},{y0 + f:.1f}" {st}/>']
        for k in range(3):
            yy = y0 + h * (0.45 + k * 0.16)
            o.append(f'<line x1="{x0 + w * 0.18:.1f}" y1="{yy:.1f}" x2="{x0 + w * 0.82:.1f}" y2="{yy:.1f}" {st}/>')
        return "".join(o)
    if kind in ("dest", "domain", "country"):    # dominio: globo
        rr = r * 0.55
        return (f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{rr:.1f}" {st}/>'
                f'<ellipse cx="{x:.1f}" cy="{y:.1f}" rx="{rr * 0.42:.1f}" ry="{rr:.1f}" {st}/>'
                f'<line x1="{x - rr:.1f}" y1="{y:.1f}" x2="{x + rr:.1f}" y2="{y:.1f}" {st}/>'
                f'<line x1="{x - rr * 0.86:.1f}" y1="{y - rr * 0.5:.1f}" x2="{x + rr * 0.86:.1f}" y2="{y - rr * 0.5:.1f}" {st}/>'
                f'<line x1="{x - rr * 0.86:.1f}" y1="{y + rr * 0.5:.1f}" x2="{x + rr * 0.86:.1f}" y2="{y + rr * 0.5:.1f}" {st}/>')
    return ""


def graph_svg(rep) -> str:
    """Il grafo dell'email con la disposizione Gerarchica della GUI (email in alto, poi domini delle
    intestazioni, percorso dei server, link con i loro IP, altri IP degli header, allegati), in SVG."""
    from . import graph
    try:
        nodes, edges = graph.build(rep)
    except Exception:  # noqa: BLE001  - il grafo non deve mai impedire il report
        return ""
    if len(nodes) < 2:
        return ""
    _report_layout(nodes)
    pos = {n.id: n for n in nodes}
    pad_x, pad_top, pad_bottom = 80.0, 50.0, 46.0
    x0 = min(n.x for n in nodes) - pad_x
    x1 = max(n.x for n in nodes) + pad_x
    y0 = min(n.y for n in nodes) - pad_top
    y1 = max(n.y for n in nodes) + pad_bottom
    w, h = x1 - x0, y1 - y0
    o = [f'<svg class="graph" viewBox="{x0:.0f} {y0:.0f} {w:.0f} {h:.0f}" xmlns="http://www.w3.org/2000/svg" role="img" '
         f'style="aspect-ratio:{w:.0f}/{h:.0f}">', f'<rect x="{x0:.0f}" y="{y0:.0f}" width="{w:.0f}" height="{h:.0f}" class="gbg"/>']
    wmax = max((e.weight for e in edges), default=1.0) or 1.0
    labels = []
    for e in edges:
        a, b = pos.get(e.a), pos.get(e.b)
        if a is None or b is None:
            continue
        sw = 0.8 + 1.8 * math.log1p(e.weight) / math.log1p(wmax)
        route = e.color == graph_route_color()
        o.append(f'<line x1="{a.x:.1f}" y1="{a.y:.1f}" x2="{b.x:.1f}" y2="{b.y:.1f}" stroke="{e.color}" '
                 f'stroke-width="{sw:.2f}" stroke-linecap="round"' + (' stroke-dasharray="6 3"' if route else "")
                 + ' opacity=".85"/>')
        if e.label:
            labels.append(f'<text x="{(a.x + b.x) / 2:.1f}" y="{(a.y + b.y) / 2 - 3:.1f}" class="gel">{_e(e.label[:28])}</text>')
    o += labels
    for n in nodes:
        r = n.size / 2
        border = n.color or graph.KIND_COLOR.get(n.kind, graph.EDGE_COLOR)
        bg = graph.TARGET_BG if n.kind == "phone" else "#ffffff"
        bw = 2.5 if n.kind == "phone" else 1.6
        tip = n.label + (f" · {n.info.get('place')}" if n.info.get("place") else "") + (
            f" · {n.info.get('org')}" if n.info.get("org") else "")
        o.append(f'<g><title>{_e(tip)}</title><circle cx="{n.x:.1f}" cy="{n.y:.1f}" r="{r:.1f}" fill="{bg}" stroke="{border}" '
                 f'stroke-width="{bw}"/>')
        ink = _mix(border, "#000000", 0.2)
        g = _glyph_svg(n.kind, n.x, n.y, r, ink)
        if g:
            o.append(g)
        elif n.glyph:
            o.append(f'<text x="{n.x:.1f}" y="{n.y + r * 0.28:.1f}" class="gglyph" fill="{ink}" '
                     f'style="font-size:{max(6, r * 0.75):.0f}px">{_e(n.glyph)}</text>')
        label = n.label if len(n.label) <= 26 else n.label[:25] + "…"
        o.append(f'<text x="{n.x:.1f}" y="{n.y + r + 13:.1f}" class="glab{" groot" if n.kind == "phone" else ""}">'
                 f'{_e(label)}</text></g>')
    o.append("</svg>")
    return "".join(o)


def _report_layout(nodes) -> None:
    """Disposizione gerarchica compatta per la pagina: email in alto; sotto, i server del percorso in
    ordine (collegati da sinistra a destra), poi domini, link e allegati, ognuno con i suoi figli (IP dei
    link, IP degli header) sotto di sé. Se la fila è troppo lunga va a capo su più righe, così il grafo
    resta leggibile in un A4 invece di diventare una scala verticale o una striscia sottilissima."""
    from .graph import IDEAL
    by_id = {n.id: n for n in nodes}
    route = sorted((n for n in nodes if n.id.startswith("srv:")), key=lambda n: int(n.id[4:]))
    parent = {n.id: ("mail" if n.id.startswith("srv:") else (n.parent if n.parent in by_id else None)) for n in nodes}
    order = {"server": 0, "domain": 1, "dest": 2, "file": 3}
    kids: dict = {}
    for n in nodes:
        kids.setdefault(parent[n.id], []).append(n)
    for lst in kids.values():
        lst.sort(key=lambda n: (order.get(n.kind, 4), route.index(n) if n in route else 0, n.label.lower()))
    sx, sy = IDEAL * 1.15, IDEAL * 1.0

    def place(n, depth: int, cursor: list) -> None:          # coordinate locali del sottoalbero
        ch = kids.get(n.id, [])
        n.y = depth * sy
        if not ch:
            n.x = cursor[0]
            cursor[0] += sx
            return
        if len(ch) > 3 and not any(kids.get(c.id) for c in ch):
            cols = min(len(ch), max(2, int(math.ceil(math.sqrt(len(ch))))))
            x0 = cursor[0]
            for i, c in enumerate(ch):
                c.x = x0 + (i % cols) * sx
                c.y = (depth + 1) * sy + (i // cols) * sy * 0.6
            cursor[0] = x0 + cols * sx
            n.x = x0 + (cols - 1) * sx / 2
            return
        for c in ch:
            place(c, depth + 1, cursor)
        n.x = (ch[0].x + ch[-1].x) / 2

    def subtree(n) -> list:
        out = [n]
        for c in kids.get(n.id, []):
            out += subtree(c)
        return out
    roots = kids.get(None, [])
    root = by_id.get("mail") or (roots[0] if roots else None)
    if root is None:
        return
    blocks = []                                              # (nodi, larghezza, altezza) per ogni figlio dell'email
    for c in kids.get(root.id, []):
        place(c, 0, [0.0])
        sub = subtree(c)
        x0 = min(n.x for n in sub)
        for n in sub:
            n.x -= x0
        blocks.append((sub, max(n.x for n in sub) + sx, max(n.y for n in sub) + sy))
    total = sum(w for _s, w, _h in blocks)
    max_w = max(sx * 6, min(total, max(sx * 9, total / max(1, math.ceil(total / (sx * 12))))))
    lines, cur, cw = [], [], 0.0
    for bl in blocks:
        if cur and cw + bl[1] > max_w + 1:
            lines.append((cur, cw))
            cur, cw = [], 0.0
        cur.append(bl)
        cw += bl[1]
    if cur:
        lines.append((cur, cw))
    width = max((w for _l, w in lines), default=sx)
    y = sy * 1.1
    for line, lw in lines:
        x = (width - lw) / 2
        for sub, w, _h in line:
            for n in sub:
                n.x += x
                n.y += y
            x += w
        y += max(h for _s, _w, h in line) + sy * 0.25
    root.x, root.y = width / 2 - sx / 2, 0.0
    for r in roots:
        if r is not root:                                    # nodi orfani (non dovrebbero esserci): in fondo
            r.x, r.y = 0.0, y
            y += sy


def graph_route_color() -> str:
    from .graph import ROUTE_COLOR
    return ROUTE_COLOR


def _mix(c1: str, c2: str, t: float) -> str:
    try:
        a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
        b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    except (ValueError, IndexError):
        return c1
    return "#%02x%02x%02x" % tuple(int(x + (y - x) * t) for x, y in zip(a, b))


LINK_COLOR = "#22d3ee"
HEADER_COLOR = "#94a3b8"


def _chip(text: str, level: int) -> str:
    return f'<span class="chip" style="background:{risk.color_of(level)}">{_e(text)}</span>'


def _kv(rows) -> str:
    return '<div class="kv">' + "".join(f"<b>{_e(k)}</b><span>{v}</span>" for k, v in rows) + "</div>"


def build(rep) -> str:
    s = rep.source
    o = [f'<!doctype html><html lang="{language()}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
         f'<title>EmailSnex · {_e(rep.subject or s.name)}</title><style>{CSS}</style></head><body><main>',
         f'<header><div><h1>Email<b>Snex</b> · {_e(tr("report dell'email"))}</h1><div class="dim">{_e(rep.subject or tr("(senza oggetto)"))}</div></div>'
         f'<div class="meta">{_e(s.name)}<br>{_e(tr("analizzato il"))} {_e(rep.analyzed_at)}<br>EmailSnex v{_e(__version__)}</div></header>']
    au = rep.auth_summary()
    cards = (("pericolosità", f"{rep.level}/5 {tr(risk.VERDICTS[rep.level])}", ""), ("punti", rep.score, "err" if rep.level >= 3 else ""),
             ("SPF", au["SPF"], RESULT_CLASS.get(au["SPF"], "")), ("DKIM", au["DKIM"], RESULT_CLASS.get(au["DKIM"], "")),
             ("DMARC", au["DMARC"], RESULT_CLASS.get(au["DMARC"], "")), ("passaggi", len(rep.hops), ""),
             ("tempo di consegna", fmt_delay(rep.total_delay), ""), ("link", len(rep.content.links), ""),
             ("allegati", len(rep.content.attachments), "warn" if rep.content.attachments else ""))
    o.append('<div class="cards">' + "".join(
        f'<div class="card"><small>{_e(tr(k))}</small><span class="{c}"' + (f' style="color:{risk.color_of(rep.level)}"' if k == "pericolosità" else "")
        + f'>{_e(v)}</span></div>' for k, v, c in cards) + "</div>")
    o.append(f"<h2>{tr('Riepilogo')}</h2>" + _kv([
        (tr("Da"), _e(f"{rep.from_name} <{rep.from_addr}>" if rep.from_name else rep.from_addr)), (tr("A"), _e(rep.to)),
        ("Cc", _e(rep.cc or "-")), (tr("Rispondi a"), _e(rep.reply_to or "-")), ("Return-Path", _e(rep.return_path or "-")),
        (tr("Data"), _e(rep.date)), ("Message-ID", _e(rep.message_id)), (tr("Programma"), _e(rep.mailer or "-")),
        ("File", _e(f"{s.name} · {s.kind} · {s.size:,} byte".replace(",", "."))),
        *([(tr("Hash del file"), '<span class="m">' + "<br>".join(f"{_e(tr(k))} {_e(v)}" for k, v in s.hash_rows()) + "</span>")]
          if s.hash_rows() else []),
        (tr("Note"), _e("; ".join(s.notes + rep.notes) or "-"))]))
    o.append(f"<h2>{tr('Indicatori')} ({len(rep.indicators)})</h2>")
    o.append('<p class="dim">' + _e(tr("I punti degli indicatori si sommano; il totale dà il livello:")) + ' ' + " · ".join(
        (f'<b style="color:{risk.color_of(k)}">' if k == rep.level else "<span>") + f"{k} = {risk.band_text(k)}"
        + ("</b>" if k == rep.level else "</span>") for k in range(risk.MAX + 1)) + "</p>")
    if rep.indicators:
        o.append(f"<table><thead><tr><th class=n>{tr('punti')}</th><th>{tr('categoria')}</th><th>{tr('indicatore')}</th></tr></thead><tbody>")
        for i in rep.indicators:
            o.append(f'<tr><td class="n">{_chip(str(i.points), min(5, i.points))}</td><td>{_e(tr(i.category))}</td>'
                     f'<td>{_e(i.title)}<div class="why">{_e(i.detail)}</div></td></tr>')
        o.append("</tbody></table>")
    else:
        o.append(f'<p class="dim">{_e(tr("nessun segnale sospetto"))}</p>')
    # autenticazione
    o.append(f"<h2>{tr('Autenticazione')}</h2>")
    rows = []
    if rep.spf:
        rows.append(("SPF", f'<span class="{RESULT_CLASS.get(rep.spf.result, "")}">{_e(rep.spf.result)}</span> · {_e(tr("dominio"))} '
                     f'{_e(rep.spf.domain or "-")} · IP {_e(rep.spf.ip or "-")} ({_e(rep.spf_ip_source)})'
                     + (f'<div class="why">{_e(rep.spf.mechanism or tr_parts(rep.spf.reason))}</div>' if (rep.spf.mechanism or rep.spf.reason) else "")))
    for d in rep.dkim:
        rows.append(("DKIM", f'<span class="{RESULT_CLASS.get(d.result, "")}">{_e(d.result)}</span> · d={_e(d.domain)} s={_e(d.selector)} '
                     f'{_e(d.algorithm)} {_e(d.key_bits or "")} bit' + (f'<div class="why">{_e(tr_parts(d.reason))}</div>' if d.reason else "")))
    if not rep.dkim:
        rows.append(("DKIM", f'<span class="dim">{_e(tr("nessuna firma"))}</span>'))
    if rep.dmarc:
        rows.append(("DMARC", f'<span class="{RESULT_CLASS.get(rep.dmarc.result, "")}">{_e(rep.dmarc.result)}</span> · p={_e(rep.dmarc.policy or "-")} '
                     f'· {_e(tr("SPF allineato"))} {_e(tr("sì") if rep.dmarc.spf_aligned else tr("no"))} · {_e(tr("DKIM allineato"))} {_e(tr("sì") if rep.dmarc.dkim_aligned else tr("no"))}'
                     + (f'<div class="why">{_e(tr_parts(rep.dmarc.reason))}</div>' if rep.dmarc.reason else "")
                     + (f'<div class="why m">{_e(rep.dmarc.record)}</div>' if rep.dmarc.record else "")))
    if rep.arc and rep.arc.instances:
        rows.append(("ARC", f'{_e(rep.arc.chain)} · {rep.arc.instances} {_e(tr("istanze"))} · '
                     + "; ".join(f'i={x["i"]} {_e(x["domain"])} seal={_e(x["seal"])} cv={_e(x["cv"])}' for x in rep.arc.sets)))
    o.append(_kv(rows))
    if rep.auth_results:
        o.append(f"<table style='margin-top:10px'><thead><tr><th>server</th><th>{tr('metodo')}</th><th>{tr('esito')}</th><th>{tr('dettagli')}</th></tr></thead><tbody>")
        for e in rep.auth_results:
            o.append(f'<tr><td>{_e(e.authserv)}<div class="why">{_e(e.header)}</div></td><td>{_e(e.method)}</td>'
                     f'<td class="{RESULT_CLASS.get(e.result, "")}">{_e(e.result)}</td>'
                     f'<td class="m">{_e(" ".join(f"{k}={v}" for k, v in e.props.items()))}<div class="why">{_e(e.comment)}</div></td></tr>')
        o.append("</tbody></table>")
    # percorso
    o.append(f"<h2>{tr('Percorso')} ({len(rep.hops)} {tr('passaggi')} · {_e(fmt_delay(rep.total_delay))})</h2>")
    if rep.hops:
        o.append(f"<table><thead><tr><th class=n>#</th><th>{tr('da')}</th><th>{tr('a')}</th><th>{tr('protocollo')}</th><th>{tr('data')}</th><th class=n>{tr('ritardo')}</th></tr></thead><tbody>")
        for h in rep.hops:
            info = rep.ip_info.get(h.from_ip, {})
            where = " · ".join(x for x in (info.get("place"), info.get("org")) if x)
            o.append(f'<tr><td class="n">{h.index}</td><td>{_e(h.from_name)}<div class="why m">{_e(h.from_ip)} {_e(where)}</div>'
                     + (f'<div class="why">{_e("; ".join(tr(x) for x in h.notes))}</div>' if h.notes else "")
                     + f'</td><td>{_e(h.by_host)}</td><td>{_e(h.protocol)}{" 🔒" if h.encrypted else ""}<div class="why">{_e(h.tls)}</div></td>'
                     f'<td class="m">{_e(h.date.strftime("%Y-%m-%d %H:%M:%S %z") if h.date else h.date_raw)}</td>'
                     f'<td class="n {"err" if (h.delay or 0) < -60 else ""}">{_e(fmt_delay(h.delay))}</td></tr>')
        o.append("</tbody></table>")
    svg = map_svg(rep)
    if svg:
        o.append(f"<h2>{tr('Mappa del percorso')}</h2>{svg}<div class='legend'><i>{tr('numeri = ordine dei server')}</i>"
                 f"<i style='color:{LINK_COLOR}'>◆ {tr('IP dei link')}</i><i style='color:{HEADER_COLOR}'>◆ {tr('altri IP negli header')}</i>"
                 + "".join(f'<i style="color:{c}">● {_e(tr(n))}</i>' for c, n in zip(risk.COLORS, risk.NAMES)) + "</div>")
    gsvg = graph_svg(rep)
    if gsvg:
        o.append(f"<h2>{tr('Grafo gerarchico')}</h2><div class='gwrap'>{gsvg}</div><div class='legend'>"
                 f"<i>{_e(tr('email in alto · sotto: domini di From / Reply-To / Return-Path, percorso dei server, link con i loro IP, altri IP degli header, allegati'))}</i>"
                 f"<i style='color:#f5b942'>- - {tr('percorso')}</i><i style='color:#dc2626'>● {tr('sospetto')}</i></div>")
    def _ipcell(n) -> str:
        if n.ip:
            return _e(n.ip)
        note = getattr(n, "ip_note", "")
        return '<span class="why">' + _e(tr(note)) + "</span>" if note else ""

    if rep.nodes:
        o.append(f"<h2>{tr('Server e IP')}</h2><table><thead><tr><th class=n>#</th><th>server</th><th>IP</th><th>{tr('ruolo')}</th><th>{tr('posizione')}</th><th>{tr('organizzazione')}</th><th>reverse DNS</th></tr></thead><tbody>")
        roles = {"origin": "origine", "sender": "server di invio", "relay": "passaggio", "recipient": "destinatario"}
        for i, n in enumerate(rep.nodes, 1):
            o.append(f'<tr><td class="n">{i}</td><td>{_e(n.name)}</td><td class="m">{_ipcell(n)}</td><td>{_e(tr(roles.get(n.role, n.role)))}</td>'
                     f'<td>{_e(n.place)}</td><td>{_e(" ".join(x for x in (n.asn, n.org) if x))}</td><td class="m">{_e(n.rdns)}'
                     + (f'<div class="why err">{_e(n.reputation)}</div>' if n.reputation else "") + "</td></tr>")
        o.append("</tbody></table>")
    extra = getattr(rep, "extra_nodes", [])
    if extra:
        o.append(f"<h2>{tr('Altri IP: link e header')} ({len(extra)})</h2><table><thead><tr><th>{tr('tipo')}</th><th>{tr('dominio / nome')}</th><th>IP</th>"
                 f"<th>{tr('posizione')}</th><th>{tr('organizzazione')}</th><th>reverse DNS</th><th>{tr('dove')}</th></tr></thead><tbody>")
        for n in extra:
            o.append(f'<tr><td>{"link" if n.role == "link" else "header"}</td><td>{_e(n.name)}</td><td class="m">{_e(n.ip)}</td>'
                     f'<td>{_e(n.place or "—")}</td><td>{_e(" ".join(x for x in (n.asn, n.org) if x))}</td><td class="m">{_e(n.rdns)}'
                     + (f'<div class="why err">{_e(n.reputation)}</div>' if n.reputation else "")
                     + f'</td><td>{_e("; ".join(n.notes))}</td></tr>')
        o.append("</tbody></table>")
    if rep.origin_hints:
        o.append(f"<h2>{tr('Header che rivelano l' + chr(39) + 'origine')}</h2><table><tbody>" + "".join(
            f'<tr><td>{_e(h)}</td><td class="m">{_e(v)}</td></tr>' for h, v, _ip in rep.origin_hints) + "</tbody></table>")
    # DNS
    if rep.domain_dns:
        o.append(f"<h2>{tr('DNS dei domini')}</h2>")
        for d, info in rep.domain_dns.items():
            o.append(f"<h3 class='dim'>{_e(d)}</h3>" + _kv([(k, "<br>".join(_e(x) for x in v) or '<span class="dim">-</span>')
                                                            for k, v in info.items()]))
    # link
    links = rep.content.links
    if links:
        o.append(f"<h2>Link ({len(links)})</h2><table><thead><tr><th>{tr('indirizzo')}</th><th>{tr('testo')}</th><th>{tr('note')}</th></tr></thead><tbody>")
        for ln in links:
            info = rep.link_hosts.get(ln.host, {})
            notes = [tr_parts(n) for n in ln.notes] + ([info["lookalike"]] if info.get("lookalike") else []) + ([ln.reputation] if ln.reputation else [])
            o.append(f'<tr><td class="m">{_e(ln.url[:300])}</td><td>{_e(ln.text[:120])}</td>'
                     f'<td class="{"warn" if notes else "dim"}">{_e("; ".join(notes) or "-")}</td></tr>')
        o.append("</tbody></table>")
    atts = rep.content.attachments
    if atts:
        o.append(f"<h2>{tr('Allegati')} ({len(atts)})</h2><table><thead><tr><th>{tr('nome')}</th><th>{tr('tipo')}</th><th class=n>byte</th><th>hash</th><th>{tr('note')}</th></tr></thead><tbody>")
        for a in atts:
            o.append(f'<tr><td>{_e(a.filename)}</td><td>{_e(a.content_type)}<div class="why">{_e(a.magic)}</div></td>'
                     f'<td class="n">{a.size:,}</td><td class="m">MD5 {_e(a.md5)}<br>SHA-1 {_e(a.sha1)}<br>SHA-256 {_e(a.sha256)}</td>'
                     f'<td class="{"err" if a.notes else "dim"}">{_e("; ".join(tr_parts(n) for n in a.notes) or "-")}</td></tr>'.replace(",", "."))
        o.append("</tbody></table>")
    try:
        from .deep.render import to_html as _deep_html
        o.append(_deep_html(rep))
    except Exception as ex:  # l'analisi approfondita non deve mai impedire il report
        o.append(f'<p class="warn">{_e(tr("Analisi approfondita non disponibile"))}: {_e(type(ex).__name__)}</p>')
    if rep.intel:
        o.append(f"<h2>{tr('Servizi esterni')}</h2><table><thead><tr><th>{tr('indicatore')}</th><th>{tr('servizio')}</th><th>{tr('esito')}</th></tr></thead><tbody>")
        for key, res in rep.intel.items():
            for svc, r in res.items():
                o.append(f'<tr><td class="m">{_e(key)}</td><td>{_e(svc)}</td><td class="{VERDICT_CLASS.get(r.get("verdict"), "")}">'
                         f'{_e(r.get("summary", ""))}' + (f'<div class="why">{_e(r["url"])}</div>' if r.get("url") else "") + "</td></tr>")
        o.append("</tbody></table>")
    o.append("<h2>Header</h2><pre>" + _e("\n".join(f"{k}: {v}" for k, v in rep.headers)) + "</pre>")
    o.append(f'<footer>EmailSnex v{_e(__version__)} · DNS: {_e(tr(rep.dns_mode))} · {len(rep.dns_log)} query · '
             f'IP Geolocation by DB-IP (CC BY 4.0) · Natural Earth · {_e(tr("analisi in"))} {rep.duration:.1f} s</footer></main></body></html>')
    return "".join(o)


def safe_name(s: str, n: int = 50) -> str:
    s = re.sub(r"[^\w.-]+", "_", s or "email").strip("_")
    return (s[:n] or "email")


def write(rep, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"emailsnex-{safe_name(os.path.splitext(rep.source.name)[0])}-{time.strftime('%Y%m%d-%H%M%S')}.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(build(rep))
    return path


def _browser() -> str | None:
    """Edge o Chrome / Chromium installati: servono solo per stampare l'HTML in PDF (modalità headless)."""
    import shutil
    cands = []
    if os.name == "nt":
        for base in (os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                     os.environ.get("PROGRAMFILES", r"C:\Program Files"), os.environ.get("LOCALAPPDATA", "")):
            if base:
                cands += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                          os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                          os.path.join(base, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")]
    else:
        cands += [shutil.which(x) or "" for x in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser")]
        cands += ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/opt/pw-browsers/chromium"]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


class PdfError(Exception):
    pass


def write_pdf(rep, out_dir: str, timeout: float = 90, html_path: str | None = None, keep_html: bool = True) -> str:
    """Report in PDF (A4, colori chiari di stampa): fa stampare l'HTML a Edge/Chrome in modalità headless,
    senza finestre. Nessun pacchetto in più. PdfError se il browser manca o fallisce.
    html_path: report HTML già scritto da usare; keep_html=False: l'HTML scritto qui serve solo per la
    stampa e viene cancellato (resta solo il PDF)."""
    exe = _browser()
    if not exe:
        raise PdfError("Edge o Chrome non trovati: apri il report HTML e usa Stampa → Salva come PDF")
    own = html_path is None
    if own:
        html_path = write(rep, out_dir)
    try:
        return _print_pdf(exe, html_path, timeout)
    finally:
        if own and not keep_html:
            try:
                os.remove(html_path)
            except OSError:
                pass


def _print_pdf(exe: str, html_path: str, timeout: float) -> str:
    import subprocess
    from pathlib import Path
    pdf = os.path.splitext(html_path)[0] + ".pdf"
    if True:                                    # headless usa già un profilo temporaneo: Edge aperto non dà fastidio
        cmd = [exe, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
               "--disable-extensions", "--no-pdf-header-footer", "--print-to-pdf-no-header",
               f"--print-to-pdf={pdf}", Path(html_path).resolve().as_uri()]
        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
            cmd.insert(1, "--no-sandbox")                      # Chromium da root (Linux) non parte senza
        flags = 0x08000000 if os.name == "nt" else 0          # CREATE_NO_WINDOW
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=flags)
        except subprocess.TimeoutExpired as e:
            raise PdfError("il browser non ha finito la stampa in tempo") from e
    if not os.path.isfile(pdf) or os.path.getsize(pdf) < 1000:
        err = (r.stderr or b"").decode(errors="replace").strip().splitlines()[-1:] if r else []
        raise PdfError("PDF non creato" + (f": {err[0][:200]}" if err else ""))
    return pdf


def write_json(rep, out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"emailsnex-{safe_name(os.path.splitext(rep.source.name)[0])}-{time.strftime('%Y%m%d-%H%M%S')}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rep.as_dict(), f, indent=1, ensure_ascii=False, default=str)
    return path


CSS = """
:root{--bg:#07090c;--panel:#0d1117;--panel2:#121821;--border:#1c2530;--text:#d5dde6;--soft:#aab6c3;--dim:#6e7b89;
--accent:#7b95dd;--ok:#34d399;--warn:#fbbf24;--err:#f87171;--sea:#080c12;--land:#141c27;--edge:#263444}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",Inter,"Helvetica Neue",Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:20px;border-bottom:1px solid var(--border);padding-bottom:14px}
h1{font-size:24px;margin:0;letter-spacing:.3px}h1 b{color:var(--accent);font-weight:600}
h2{font-size:13px;letter-spacing:1.4px;text-transform:uppercase;color:var(--accent);margin:34px 0 10px;
border-left:3px solid var(--accent);padding-left:9px}
.meta{color:var(--dim);font-size:12px;text-align:right}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px}
.card small{display:block;color:var(--dim);font-size:10.5px;letter-spacing:1px;text-transform:uppercase}
.card span{font:600 21px/1.3 Consolas,"Cascadia Mono",monospace}
.err{color:var(--err)}.ok{color:var(--ok)}.warn{color:var(--warn)}.dim{color:var(--dim)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:6px;font-size:12.5px}
th{font-size:10.5px;letter-spacing:.9px;text-transform:uppercase;color:var(--dim);text-align:left;
padding:7px 9px;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:6px 9px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}td.n,th.n{text-align:right;white-space:nowrap;font-family:Consolas,"Cascadia Mono",monospace}
td.m,span.m{overflow-wrap:anywhere;font-family:Consolas,"Cascadia Mono",monospace;font-size:12px}
.chip{display:inline-block;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:600;color:#0a0d12;white-space:nowrap}
.why{color:var(--soft);font-size:11.5px}
.deep h3{margin:18px 0 6px}.deep .kv span,.deep td{overflow-wrap:anywhere}.deep .kv{margin:4px 0}
.kv{display:grid;grid-template-columns:150px 1fr;gap:3px 14px;background:var(--panel);border:1px solid var(--border);
border-radius:6px;padding:12px 14px}.kv b{color:var(--dim);font-weight:400}
.map{width:100%;height:auto;border:1px solid var(--border);border-radius:6px;display:block}
.sea{fill:var(--sea)}.land{fill:var(--land);stroke:var(--edge);stroke-width:.5}
.h1{fill:#1b2540}.h2{fill:#243257}.h3{fill:#30437a}.h4{fill:#3e569c}.h5{fill:#5069b8}
.dot{stroke:var(--sea);stroke-width:.8}.phone{fill:var(--panel2);stroke:var(--accent);stroke-width:1.4}
.home{fill:var(--text);font:600 11px Consolas,monospace;text-anchor:middle}
.legend{color:var(--dim);font-size:11.5px;margin-top:6px}.legend i{font-style:normal;margin-right:10px}
details{margin-top:8px}summary{cursor:pointer;color:var(--soft);padding:6px 0}
pre{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.4 Consolas,"Cascadia Mono",monospace;color:var(--soft)}
.gwrap{border:1px solid var(--border);border-radius:6px;overflow:hidden;break-inside:avoid;page-break-inside:avoid;background:var(--sea)}
.graph{width:100%;height:auto;display:block;max-height:720px;margin:0 auto}.gbg{fill:var(--sea)}
.gel{fill:var(--dim);font:9px "Segoe UI",Arial,sans-serif;text-anchor:middle;paint-order:stroke;stroke:var(--sea);stroke-width:3px}
.glab{fill:var(--text);font:600 10px "Segoe UI",Arial,sans-serif;text-anchor:middle;paint-order:stroke;stroke:var(--sea);stroke-width:3px}
.groot{fill:#d97706;font-size:12px}.gglyph{font:700 10px "Segoe UI",Arial,sans-serif;text-anchor:middle}
.route{stroke:#f5b942;stroke-width:1.6;fill:none;stroke-dasharray:5 3}.hopn{fill:#f5b942;font:600 10px Consolas,monospace}
footer{margin-top:40px;border-top:1px solid var(--border);padding-top:12px;color:var(--dim);font-size:11.5px}
@media print{:root{--bg:#fff;--panel:#fff;--panel2:#f3f5f8;--border:#c9d1da;--text:#111;--soft:#333;--dim:#555;
--accent:#2f4aa0;--sea:#eef3f8;--land:#fbfbf9;--edge:#aab4c0}
.h1{fill:#dfe6f7}.h2{fill:#c3d0f0}.h3{fill:#a3b6e6}.h4{fill:#8098d8}.h5{fill:#5f7bc8}
main{max-width:none;padding:0}h2{break-after:avoid}tr,.mark,.card{break-inside:avoid}details{display:block}
details>summary{display:none}body{font-size:11px}table{font-size:10.5px}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}pre{white-space:pre-wrap}}
@media print{.graph{max-height:170mm;width:auto;max-width:100%}}
@page{size:A4;margin:12mm 10mm}
"""
