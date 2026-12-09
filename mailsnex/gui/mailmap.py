# EmailSnex — mappa del percorso dell'email.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""La stessa mappa di PCSnex / DroidSnex (mapview.MapView: mappa vettoriale Natural Earth, zoom
progressivo, inerzia, raggruppamento dei punti vicini, stati colorati), usata per il percorso
dell'email:

* un punto per ogni server con una posizione (colore = pericolosità; verde = server del destinatario);
* la linea tratteggiata arancio è il percorso, nell'ordine dei Received, con il numero del passaggio;
* se in Config è impostata la tua posizione, il percorso arriva fino a te (icona del PC);
* punti azzurri = IP dei domini dei link nel corpo, punti grigi = altri IP scritti negli header
  (X-Originating-IP, "via", proxy…): fuori dal percorso, senza linea.

Clic su un punto = dettagli del server; passando sopra compare il riepilogo.
"""
from __future__ import annotations

import customtkinter as ctk

from ..i18n import tr
from . import theme
from .mapview import Link, MapView

ROLE = {"origin": "origine", "sender": "server di invio", "relay": "passaggio", "recipient": "destinatario",
        "header": "altro IP negli header", "link": "IP di un link"}
LINK_COLOR = "#22d3ee"       # IP dei link nel corpo
HEADER_COLOR = "#94a3b8"     # altri IP degli header, fuori dal percorso


class MailMap(MapView):
    def __init__(self, master, fonts, on_select=None, dark: bool = True):
        super().__init__(master, fonts, on_select=on_select, dark=dark)
        self._nodes_by_key: dict[str, object] = {}
        self.show_route = True
        # legenda: server esterni / del destinatario al posto di non fidate / fidate
        self.lg_untrusted.configure(text="● " + tr("server del percorso") + " 0", text_color=theme.ACCENT)
        self.lg_trusted.configure(text="● " + tr("destinatario") + " 0")
        self.lg_rate.configure(text=tr("nessuna email"))
        kids = self.legend.winfo_children()
        if kids:
            last = kids[-1]
            if isinstance(last, ctk.CTkLabel):
                last.configure(text=tr("linea arancio = percorso, numeri = passaggi") + "\n"
                               + tr("colore del punto = pericolosità dell'IP") + "\n"
                               + tr("azzurro = IP dei link · grigio = altri IP negli header") + "\n"
                               + tr("stati evidenziati = attraversati · numero = server nello stesso punto"))

        # seconda riga: gli IP fuori dal percorso (link del corpo, altri header)
        top = self.lg_trusted.master
        row = ctk.CTkFrame(self.legend, fg_color="transparent")
        row.pack(anchor="w", padx=10, pady=(0, 2), after=top)
        self.lg_link = ctk.CTkLabel(row, text="● " + tr("IP dei link") + " 0", font=fonts.bold, text_color=LINK_COLOR)
        self.lg_link.pack(side="left")
        self.lg_header = ctk.CTkLabel(row, text="● " + tr("altri IP header") + " 0", font=fonts.bold,
                                      text_color=HEADER_COLOR)
        self.lg_header.pack(side="left", padx=(14, 0))

    def set_route(self, nodes: list, title: str = "", extra: list | None = None) -> None:
        """nodes: analyzer.Node del percorso, in ordine. extra: gli altri IP (role "link" / "header"),
        punti senza linea. Punti, percorso e legenda."""
        links, unlocated = [], 0
        self._nodes_by_key = {}
        extra = list(extra or [])
        for i, n in enumerate(nodes + extra, 1):
            if n.lat is None or n.lon is None:
                if n.public:
                    unlocated += 1
                continue
            on_route = i <= len(nodes)
            label = f"{i}. {n.name}" if on_route else f"{'link' if n.role == 'link' else 'header'} · {n.name}"
            key = f"{n.lat:.3f},{n.lon:.3f}|{n.ip or n.name}|{n.id}"
            link = Link(key=key, lat=n.lat, lon=n.lon, place=n.place or "?", trusted=n.role == "recipient", ip=n.ip,
                        dests=[label], apps=[tr(ROLE.get(n.role, n.role))], conns=1,
                        active=1 if n.role in ("origin", "sender") else 0, total=1, risk=n.risk,
                        risk_text=n.reputation, country=n.country,
                        color=LINK_COLOR if n.role == "link" else HEADER_COLOR if n.role == "header" else "")
            self._nodes_by_key[key] = n
            links.append(link)
        self.set_links(links, unlocated, self.geo_ok)
        hops = [{"lat": n.lat, "lon": n.lon, "ttl": i, "ip": n.ip, "org": n.name, "final": n.role == "recipient"}
                for i, n in enumerate(nodes, 1) if n.lat is not None and n.lon is not None]
        self.set_traces([{"title": title, "ip": "", "hops": hops}] if hops and self.show_route else [],
                        tr("percorso dell'email") + (f" · {title}" if title else "") if hops else "")
        countries = sorted({n.country for n in nodes + extra if n.country})
        self.lg_untrusted.configure(text=f"● {tr('server del percorso')} {sum(1 for x in links if not x.trusted and not x.color)}")
        self.lg_trusted.configure(text=f"● {tr('destinatario')} {sum(1 for x in links if x.trusted)}")
        self.lg_link.configure(text=f"● {tr('IP dei link')} {sum(1 for x in links if x.color == LINK_COLOR)}")
        self.lg_header.configure(text=f"● {tr('altri IP header')} {sum(1 for x in links if x.color == HEADER_COLOR)}")
        n_ips = len({n.ip for n in nodes + extra if n.ip})
        self.lg_rate.configure(text=(f"{len(nodes)} {tr('server')} · {n_ips} IP · {len(countries)} {tr('paesi')}"
                                     + (f": {', '.join(countries[:8])}" if countries else "")) if nodes or extra else tr("nessuna email"))
        if links and self.active:
            self.after(60, self.fit_route)

    def node_of(self, link: Link | None):
        return self._nodes_by_key.get(link.key) if link else None

    def fit_route(self) -> None:
        """Inquadra tutti i punti del percorso."""
        pts = [(x.lat, x.lon) for x in self.links]
        if self.home:
            pts.append(self.home)
        if not pts:
            return
        from .mapview import project
        w, h = max(200, self.canvas.winfo_width()), max(150, self.canvas.winfo_height())
        for z in range(self.max_zoom(), 1, -1):
            xs, ys = zip(*(project(la, lo, z) for la, lo in pts))
            if max(xs) - min(xs) < w * 0.7 and max(ys) - min(ys) < h * 0.7:
                break
        z = max(2, min(z, 7))
        self.z = z
        xs, ys = zip(*(project(la, lo, z) for la, lo in pts))
        self.cx, self.cy = (min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2
        self._fitted = True
        self.redraw()

    # ---------------------------------------------------------------- avvisi e riepilogo al passaggio
    def set_note(self, text: str) -> None:
        # niente invito a impostare la posizione: per le email la posizione è facoltativa
        lines = [ln for ln in text.split("\n") if "⌖" not in ln and "posizione" not in ln.lower()]
        lines = [ln.replace(tr("destinazioni senza posizione"), tr("server senza posizione")) for ln in lines]
        super().set_note("\n".join(lines).strip())

    def _hover(self, e) -> None:
        c = self.canvas
        if self._drag or self._zoom:
            return
        link = self._hit(e.x, e.y)
        c.delete("tip")
        c.configure(cursor="hand2" if link else "fleur")
        if not link:
            return
        near = self._nearest_path(e.x, e.y)
        if near is not None and near["cl"]["ball"]:
            cl = near["cl"]
            lines = [tr("{m} server · {place}", m=len(cl["members"]), place=cl["place"])]
            lines += [f"{m.dests[0]}  {m.ip}" for m in cl["members"][:8]]
            lines.append(tr("clic per ingrandire"))
            return self._tip(e, lines, theme.ACCENT)
        n = self.node_of(link)
        lines = [link.dests[0] if link.dests else link.ip, f"{link.ip} · {link.place}" if link.ip else link.place,
                 tr(link.apps[0]) if link.apps else ""]
        if n is not None and (n.asn or n.org):
            lines.append(f"{n.asn} {n.org}".strip())
        if n is not None and n.rdns:
            lines.append(f"PTR {n.rdns}")
        if link.risk_text:
            lines.append(f"{tr('reputazione')}: {link.risk_text}")
        lines.append(tr("clic per i dettagli"))
        self._tip(e, [x for x in lines if x], theme.OK if link.trusted else link.color or theme.ACCENT)
