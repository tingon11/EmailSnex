# EmailSnex — grafo dell'email (senza Tk).  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Dal Report ai nodi e archi del grafo (GraphView nella GUI, SVG gerarchico nel report) (lo stesso grafo di PCSnex / DroidSnex).

    email ── From / Reply-To / Return-Path / Message-ID (domini)
          ── server 1 → server 2 → … → destinatario      (il percorso: archi con il ritardo, impulsi animati)
          ── link: dominio ── IP (con il paese)
          ── altri IP scritti negli header (fuori dal percorso)
          ── allegati
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import risk
from .domains import domain_of, org_domain
from .i18n import tr
from .received import fmt_delay

EDGE_COLOR = "#94a3b8"
TARGET_BG = "#fef3c7"
TARGET_BORDER = "#b45309"
KIND_COLOR = {"phone": TARGET_BORDER, "server": "#0891b2", "file": "#db2777", "domain": "#7c3aed", "hop": "#d97706",
              "app": "#2563eb", "org": "#7c3aed", "dest": "#64748b", "dest_u": "#dc2626", "dest_t": "#059669",
              "country": "#0891b2"}
LEVEL = {"phone": 0, "app": 1, "org": 2, "hop": 2, "dest": 3, "country": 3, "server": 1, "domain": 1, "file": 1}
IDEAL = 110.0
TREE_WRAP = 8               # Gerarchico: oltre 8 foglie sotto un nodo vanno a blocchi di righe


@dataclass
class Node:
    id: str
    kind: str
    label: str
    color: str = ""
    icon: str | None = None        # PNG in base64 oppure None
    glyph: str = ""                # testo dentro il cerchio se non c'è l'icona
    size: int = 30
    parent: str | None = None      # per richiudere i rami
    info: dict = field(default_factory=dict)
    x: float = 0.0
    y: float = 0.0
    fixed: bool = False
    placed: bool = False
    _photo: tuple | None = None    # (dimensione, PhotoImage)


@dataclass
class Edge:
    a: str
    b: str
    weight: float = 1.0            # decide lo spessore
    color: str = EDGE_COLOR
    label: str = ""
    rate_out: float = 0.0
    rate_in: float = 0.0
    active: int = 0

ROLE = {"origin": "origine", "sender": "server di invio", "relay": "passaggio", "recipient": "destinatario"}
ROUTE_COLOR = "#f5b942"
LINK_IP_COLOR = "#22d3ee"      # come sulla mappa
HEADER_IP_COLOR = "#94a3b8"


def build(rep) -> tuple[list[Node], list[Edge]]:
    nodes: list[Node] = []
    edges: list[Edge] = []
    root = Node("mail", "phone", (rep.subject or rep.source.name)[:40], size=56,
                info={"type": "email"})
    nodes.append(root)
    lvl_color = risk.color_of(rep.level) if rep.level else ""
    if lvl_color:
        root.color = lvl_color

    # identità: domini delle intestazioni
    seen: dict[str, Node] = {}
    for label, addr in (("From", rep.from_addr), ("Reply-To", rep.reply_to), ("Return-Path", rep.return_path),
                        ("Sender", rep.sender)):
        d = domain_of(addr)
        if not d:
            continue
        nid = f"dom:{d}"
        if nid not in seen:
            bad = any(i.ref in ("from", "reply_to", "return_path") and i.points >= 2 and d in (i.detail + i.title)
                      for i in rep.indicators)
            n = Node(nid, "domain", d, color="#dc2626" if bad else "", size=32, parent="mail",
                     info={"type": "domain", "domain": d, "roles": [label]})
            seen[nid] = n
            nodes.append(n)
            edges.append(Edge("mail", nid, 2.0, label=label))
        else:
            seen[nid].info["roles"].append(label)
            for e in edges:
                if e.b == nid:
                    e.label += " · " + label

    # percorso
    prev = "mail"
    for i, n in enumerate(rep.nodes, 1):
        nid = f"srv:{i}"
        col = risk.color_of(n.risk) if n.risk else ("#059669" if n.role == "recipient" else "")
        label = f"{i}. {n.name}"
        nodes.append(Node(nid, "server", label[:34], color=col, size=34 if n.role != "recipient" else 40, parent=prev,
                          info={"type": "server", "index": i - 1}))
        hop = next((h for h in rep.hops if h.index == n.hop), None)
        lab = ""
        if i > 1 and hop is not None and hop.delay is not None:
            lab = fmt_delay(hop.delay)
        edges.append(Edge(prev, nid, 3.0, color=ROUTE_COLOR if i > 1 else "#94a3b8", label=lab,
                          rate_out=3000.0 if i > 1 else 0.0, active=1 if n.role in ("origin", "sender") else 0))
        prev = nid

    # link: un nodo per dominio organizzativo, con i suoi host
    hosts: dict[str, list] = {}
    for ln in rep.content.links:
        if ln.host:
            hosts.setdefault(org_domain(ln.host) or ln.host, []).append(ln)
    for dom, lst in list(hosts.items())[:40]:
        nid = f"link:{dom}"
        notes = [x for ln in lst for x in ln.notes if "http)" not in x]
        info = rep.link_hosts.get(lst[0].host, {})
        bad = bool(notes) or bool(info.get("lookalike")) or bool(info.get("reputation"))
        nodes.append(Node(nid, "dest", dom, color="#dc2626" if bad else "#64748b", size=26, parent="mail",
                          info={"type": "link", "domain": dom, "urls": [x.url for x in lst][:20]}))
        edges.append(Edge("mail", nid, float(len(lst)), label=f"{len(lst)} link" if len(lst) > 1 else "link"))
        for ip in list(dict.fromkeys(ip for ln in lst for ip in ln.ips))[:6]:
            iid = f"ip:{ip}"
            if not any(x.id == iid for x in nodes):
                nodes.append(_ip_node(rep, iid, ip, nid, LINK_IP_COLOR))
            edges.append(Edge(nid, iid, 1.0))

    # altri IP degli header (X-Originating-IP, "via", proxy…): collegati al passaggio che li nomina
    route_ids = {n.hop: f"srv:{i}" for i, n in enumerate(rep.nodes, 1)}
    for n in getattr(rep, "extra_nodes", []):
        if n.role != "header":
            continue
        iid = f"ip:{n.ip}"
        if any(x.id == iid for x in nodes):
            continue
        where = n.notes[0] if n.notes else "header"
        num = where.rsplit("n.", 1)[-1] if "n." in where else ""
        parent = route_ids.get(int(num), "mail") if num.isdigit() else "mail"
        nodes.append(_ip_node(rep, iid, n.ip, parent, risk.color_of(n.risk) if n.risk else HEADER_IP_COLOR))
        edges.append(Edge(parent, iid, 1.0, label=where.split(" n.")[0]))

    # allegati
    for k, a in enumerate(rep.content.attachments):
        nid = f"att:{k}"
        nodes.append(Node(nid, "file", a.filename[:30], color="#dc2626" if a.notes else "", size=28, parent="mail",
                          info={"type": "attachment", "index": k}))
        edges.append(Edge("mail", nid, 1.5, label=tr("allegato")))
    return nodes, edges


def _ip_node(rep, iid: str, ip: str, parent: str, color: str) -> Node:
    info_ip = rep.ip_info.get(ip, {})
    return Node(iid, "org", ip, color=color, size=22, parent=parent, glyph="IP",
                info={"type": "ip", "ip": ip, "place": info_ip.get("place", ""), "org": info_ip.get("org", "")})


def tree_order(nodes: list[Node]) -> list[Node]:
    """Nodi in ordine di albero (email, poi i rami in profondità), come GraphView._order."""
    by_id = {n.id: n for n in nodes}
    kids: dict[str | None, list[Node]] = {}
    for n in nodes:
        kids.setdefault(n.parent if n.parent in by_id else None, []).append(n)
    for lst in kids.values():
        lst.sort(key=lambda n: (LEVEL.get(n.kind, 9), n.label.lower()))
    out: list[Node] = []

    def walk(p):
        for n in kids.get(p, []):
            out.append(n)
            walk(n.id)
    walk(None)
    return out


def tree_layout(nodes: list[Node]) -> None:
    """Disposizione Gerarchica (la stessa di GraphView): ogni livello su una riga, le foglie spaziate
    uniformemente e ogni padre centrato sopra i suoi figli. Scrive n.x / n.y."""
    nodes = tree_order(nodes)
    ids = {n.id for n in nodes}
    kids: dict[str | None, list[Node]] = {}
    for n in nodes:
        kids.setdefault(n.parent if n.parent in ids else None, []).append(n)
    sx, sy = IDEAL * 1.15, IDEAL * 1.3
    cursor = [0.0]

    def place(n: Node, depth: int) -> None:
        ch = kids.get(n.id, [])
        n.y = depth * sy
        if not ch:
            n.x = cursor[0]
            cursor[0] += sx
            return
        if len(ch) > TREE_WRAP and not any(kids.get(c.id) for c in ch):
            cols = max(6, int(math.ceil(math.sqrt(len(ch) * 1.6))))
            bx = sx * 1.35
            x0 = cursor[0]
            for i, c in enumerate(ch):
                c.x = x0 + (i % cols) * bx
                c.y = (depth + 1) * sy + (i // cols) * sy * 0.62
            cursor[0] = x0 + min(cols, len(ch)) * bx
            n.x = x0 + (min(cols, len(ch)) - 1) * bx / 2
            return
        for c in ch:
            place(c, depth + 1)
        n.x = (ch[0].x + ch[-1].x) / 2
    for r in kids.get(None, []):
        place(r, 0)
        cursor[0] += sx * 0.5
