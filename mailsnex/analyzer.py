# EmailSnex — analisi completa di un messaggio.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Mette insieme tutto: header, percorso, IP (posizione, ASN, reputazione), autenticazione,
contenuto, DNS del dominio mittente e indicatori. Il risultato è un `Report`, usato dalla GUI,
dalla riga di comando, dal report HTML e dall'export JSON.

    a = Analyzer(geo, asn, rep, resolver)
    report = a.analyze(source, progress=print)
"""
from __future__ import annotations

import datetime as dt
import email.utils
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from . import __version__
from . import auth as A
from . import content as C
from . import received as R
from .dnsq import DnsError, Resolver
from .domains import aligned, domain_of, lookalike, org_domain
from .loader import Source, parse
from .i18n import tr

WEBMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.it", "live.com", "live.it", "msn.com",
           "yahoo.com", "yahoo.it", "ymail.com", "aol.com", "icloud.com", "me.com", "mac.com", "libero.it", "virgilio.it",
           "tiscali.it", "alice.it", "tim.it", "email.it", "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com",
           "protonmail.com", "proton.me", "pm.me", "tutanota.com", "tuta.io", "yandex.com", "yandex.ru", "mail.ru",
           "zoho.com", "inwind.it", "fastwebnet.it", "aruba.it", "pec.it", "qq.com", "163.com", "126.com"}


@dataclass
class Node:
    """Un server del percorso (o il client di origine), per mappa e grafo."""
    id: str
    name: str
    ip: str = ""
    role: str = "relay"              # origin (client/mittente), sender (primo server), relay, recipient;
                                     # fuori dal percorso: header (altri IP negli header), link (IP dei link)
    hop: int = 0                     # indice del Received che lo nomina
    lat: float | None = None
    lon: float | None = None
    place: str = ""
    country: str = ""
    asn: str = ""
    org: str = ""
    rdns: str = ""
    reputation: str = ""
    public: bool = False
    risk: int = 0
    notes: list[str] = field(default_factory=list)
    ip_note: str = ""                # perché l'IP manca (nome interno, nome che non esiste nel DNS, analisi offline…)

    def as_dict(self) -> dict:
        d = dict(self.__dict__)
        if not d.get("ip_note"):
            d.pop("ip_note", None)
        return d


@dataclass
class Indicator:
    points: int
    category: str                    # Autenticazione, Identità, Percorso, Contenuto, Allegati, Servizi esterni
    title: str
    detail: str = ""
    ref: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Report:
    source: Source
    analyzed_at: str = ""
    version: str = __version__
    headers: list[tuple[str, str]] = field(default_factory=list)
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    to: str = ""
    cc: str = ""
    reply_to: str = ""
    return_path: str = ""
    sender: str = ""
    date: str = ""
    date_dt: dt.datetime | None = None
    message_id: str = ""
    mailer: str = ""
    hops: list[R.Hop] = field(default_factory=list)
    xhops: list[R.Hop] = field(default_factory=list)
    nodes: list[Node] = field(default_factory=list)
    extra_nodes: list[Node] = field(default_factory=list)   # IP fuori dal percorso: altri header e link del corpo
    origin_hints: list[tuple[str, str, str]] = field(default_factory=list)
    ip_info: dict[str, dict] = field(default_factory=dict)
    spf_ip: str = ""
    spf_helo: str = ""
    spf_ip_source: str = ""
    spf: A.SpfResult | None = None
    dkim: list[A.DkimResult] = field(default_factory=list)
    dmarc: A.DmarcResult | None = None
    arc: A.ArcResult | None = None
    auth_results: list[A.AuthResultsEntry] = field(default_factory=list)
    received_spf: list[dict] = field(default_factory=list)
    content: C.Content = field(default_factory=C.Content)
    domain_dns: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    link_hosts: dict[str, dict] = field(default_factory=dict)
    indicators: list[Indicator] = field(default_factory=list)
    score: int = 0
    level: int = 0
    intel: dict[str, dict[str, dict]] = field(default_factory=dict)
    online: bool = True
    dns_mode: str = ""
    dns_log: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    duration: float = 0.0
    deep: dict = field(default_factory=dict)              # analisi approfondita (vedi mailsnex/deep)

    # ------------------------------------------------------------ comodità
    @property
    def total_delay(self) -> float | None:
        return R.total_delay(self.hops)

    def auth_summary(self) -> dict[str, str]:
        return {"SPF": self.spf.result if self.spf else "—",
                "DKIM": _dkim_word(self.dkim),
                "DMARC": self.dmarc.result if self.dmarc else "—",
                "ARC": self.arc.chain if self.arc and self.arc.instances else "none"}

    def iocs(self) -> dict[str, list[str]]:
        """Indicatori da passare ai servizi esterni: IP pubblici del percorso, domini, URL, hash."""
        ips = [n.ip for n in self.nodes if n.ip and n.public and n.role in ("origin", "sender")]
        ips += [n.ip for n in self.nodes if n.ip and n.public and n.role == "relay"]
        ips += [ip for _h, _v, ip in self.origin_hints if ip and R.is_public(ip)]
        doms = [d for d in (self.from_domain, domain_of(self.reply_to), domain_of(self.return_path)) if d]
        doms += [org_domain(ln.host) for ln in self.content.links if ln.host and not re.fullmatch(r"[\d.]+", ln.host)]
        urls = [ln.url for ln in self.content.links if ln.scheme in ("http", "https") and ln.source != "image"]
        hashes = [a.sha256 for a in self.content.attachments if a.size]
        # analisi approfondita: URL dei QR code (per primi: sono il cuore del "quishing"), di PDF e HTML allegati,
        # destinazioni dei redirect leggibili offline, hash dei file dentro gli archivi
        deep = self.deep or {}
        extra = [u.get("url", "") for u in (deep.get("links") or {}).get("extra_urls", [])]
        qr = [u for u, src in ((e.get("url", ""), e.get("source")) for e in (deep.get("links") or {}).get("extra_urls", []))
              if src == "QR"]
        finals = [u.get("final", "") for u in (deep.get("links") or {}).get("unwrapped", [])]
        urls = [u for u in qr if u.startswith(("http://", "https://"))] + urls + \
            [u for u in finals if u.startswith(("http://", "https://"))]
        hashes += [h["sha256"] for h in (deep.get("attachments") or {}).get("hashes", []) if h.get("sha256")]
        out = {"ip": list(dict.fromkeys(ips)), "domain": list(dict.fromkeys(doms)), "url": list(dict.fromkeys(urls)),
               "hash": list(dict.fromkeys(hashes))}
        if extra:
            out["extra_url"] = list(dict.fromkeys(u for u in extra if u.startswith(("http://", "https://"))))
        return out

    def as_dict(self) -> dict:
        s = self.source
        return {
            "mailsnex": self.version, "analyzed_at": self.analyzed_at, "duration_s": round(self.duration, 2),
            "file": {"name": s.name, "path": s.path, "kind": s.kind, "size": s.size, "md5": s.md5, "sha1": s.sha1,
                     "sha256": s.sha256, "message_sha256": s.msg_sha256, "notes": s.notes,
                     "mbox_index": s.index, "mbox_count": s.count},
            "summary": {"subject": self.subject, "from_name": self.from_name, "from": self.from_addr,
                        "from_domain": self.from_domain, "to": self.to, "cc": self.cc, "reply_to": self.reply_to,
                        "return_path": self.return_path, "sender": self.sender, "date": self.date,
                        "message_id": self.message_id, "mailer": self.mailer},
            "risk": {"score": self.score, "level": self.level},
            "indicators": [i.as_dict() for i in self.indicators],
            "authentication": {"summary": self.auth_summary(),
                               "spf": self.spf.as_dict() if self.spf else None,
                               "spf_ip": self.spf_ip, "spf_ip_source": self.spf_ip_source,
                               "dkim": [d.as_dict() for d in self.dkim],
                               "dmarc": self.dmarc.as_dict() if self.dmarc else None,
                               "arc": self.arc.as_dict() if self.arc else None,
                               "authentication_results": [e.as_dict() for e in self.auth_results],
                               "received_spf": self.received_spf},
            "route": {"hops": [h.as_dict() for h in self.hops], "x_received": [h.as_dict() for h in self.xhops],
                      "nodes": [n.as_dict() for n in self.nodes], "total_delay_s": self.total_delay,
                      "other_ips": [n.as_dict() for n in self.extra_nodes],
                      "origin_hints": [{"header": h, "value": v, "ip": ip} for h, v, ip in self.origin_hints]},
            "ips": self.ip_info,
            "domain_dns": self.domain_dns,
            "links": [ln.as_dict() for ln in self.content.links],
            "link_hosts": self.link_hosts,
            "attachments": [a.as_dict() for a in self.content.attachments],
            "mime": [p.__dict__ for p in self.content.parts],
            "body": {"text_chars": len(self.content.text), "html_chars": len(self.content.html),
                     "forms": self.content.forms, "scripts": self.content.scripts, "iframes": self.content.iframes,
                     "remote_images": self.content.remote_images, "tracking_pixels": self.content.tracking_pixels,
                     "emails": self.content.emails},
            "external": self.intel,
            "dns": {"mode": self.dns_mode, "queries": self.dns_log},
            "headers": [{"name": n, "value": v} for n, v in self.headers],
            "notes": self.notes,
            "deep": self.deep,
        }


def _dkim_word(ds: list[A.DkimResult]) -> str:
    if not ds:
        return "none"
    rs = [d.result for d in ds]
    for w in ("pass", "fail", "temperror", "permerror", "neutral"):
        if w in rs:
            return w
    return rs[0]


def parse_addr(v: str) -> tuple[str, str]:
    name, addr = email.utils.parseaddr(v or "")
    return C.decode_header_value(name).strip().strip('"'), addr.strip()


# ====================================================================== analizzatore
class Analyzer:
    def __init__(self, geo=None, asn=None, rep=None, resolver: Resolver | None = None, cloud=None,
                 ip_api: bool = False):
        self.geo, self.asn, self.rep, self.cloud = geo, asn, rep, cloud
        self.resolver = resolver or Resolver(online=False)
        self.ip_api = ip_api                     # posizione online (ip-api.com) quando manca DB-IP

    def analyze(self, src: Source, progress: Callable[[str], None] | None = None) -> Report:
        say = progress or (lambda _m: None)
        t0 = time.monotonic()
        rep = Report(src, analyzed_at=time.strftime("%Y-%m-%d %H:%M:%S"), online=self.resolver.online)
        msg = parse(src.raw)
        say("header")
        self._headers(rep, msg)
        say("percorso (Received)")
        rep.hops = R.parse_chain(msg)
        rep.xhops = R.x_received(msg)
        rep.origin_hints = R.origin_hints(msg)
        say("IP: posizione, ASN, reputazione")
        self._ips(rep)
        self._nodes(rep)
        say("contenuto, link e allegati")
        try:
            rep.content = C.extract(msg, src.headers_only)
        except Exception as e:  # noqa: BLE001 - MIME rotto: si va avanti con gli header
            rep.notes.append(f"contenuto non leggibile: {e}")
        say("autenticazione: SPF, DKIM, DMARC, ARC")
        self._auth(rep, msg)
        if self.resolver.online:
            say("DNS del dominio mittente e dei link")
            self._domain_dns(rep)
        self._link_hosts(rep)
        say("posizione di tutti gli IP (percorso, header, link)")
        self._ip_api_fill(rep)
        self._extra_nodes(rep)
        say("analisi approfondita: allegati, firme, date, domini simili, link, HTML, reti, programma di posta")
        try:
            from . import deep
            deep.run(rep, msg, self, getattr(self, "settings", None))
        except Exception as e:  # noqa: BLE001 - l'analisi di base resta valida
            rep.deep = {"errors": [f"{type(e).__name__}: {e}"]}
        say("indicatori")
        from .indicators import evaluate
        evaluate(rep)
        rep.dns_mode = self.resolver.mode
        rep.dns_log = list(self.resolver.log)
        rep.duration = time.monotonic() - t0
        return rep

    # ------------------------------------------------------------ header
    def _headers(self, rep: Report, msg) -> None:
        for k, v in msg.items():
            rep.headers.append((k, C.decode_header_value(R.unfold(str(v))) if k.lower() not in ("received",) else R.unfold(str(v))))
        g = lambda n: C.decode_header_value(R.unfold(str(msg.get(n, "")))) if msg.get(n) is not None else ""  # noqa: E731
        rep.subject = g("Subject")
        rep.from_name, rep.from_addr = parse_addr(g("From"))
        rep.from_domain = domain_of(rep.from_addr)
        rep.to, rep.cc, rep.reply_to = g("To"), g("Cc"), parse_addr(g("Reply-To"))[1]
        rep.return_path = parse_addr(g("Return-Path"))[1] if msg.get("Return-Path") else ""
        rep.sender = parse_addr(g("Sender"))[1]
        rep.date = g("Date")
        rep.date_dt = R.parse_date(rep.date)
        rep.message_id = g("Message-ID").strip()
        rep.mailer = g("X-Mailer") or g("User-Agent") or g("X-MimeOLE")
        if len(msg.get_all("From") or []) > 1:
            rep.notes.append("più di un header From")

    # ------------------------------------------------------------ IP
    def _ip_record(self, rep: Report, ip: str) -> dict:
        if ip in rep.ip_info:
            return rep.ip_info[ip]
        d: dict = {"ip": ip, "public": R.is_public(ip)}
        if d["public"]:
            p = self.geo.lookup(ip) if self.geo is not None else None
            if p:
                d.update(lat=p.lat, lon=p.lon, city=p.city, country=p.country, place=p.name)
            a = self.asn.lookup(ip) if self.asn is not None else None
            if a:
                d.update(asn=a[0], org=a[1])
            if self.rep is not None:
                r = self.rep.lookup(None, [ip], d.get("org"))
                if r:
                    d["reputation"] = f"{r[0]} ({r[1]})"
            if self.cloud is not None and getattr(self.cloud, "available", False):
                try:
                    c = self.cloud.lookup(ip)
                    if c:
                        d["cloud"] = " ".join(str(x) for x in c if x)
                except Exception:  # noqa: BLE001
                    pass
            if self.resolver.online:
                d["ptr"] = self.resolver.ptr(ip)
        rep.ip_info[ip] = d
        return d

    def _ips(self, rep: Report) -> None:
        ips = [h.from_ip for h in rep.hops if h.from_ip] + [h.by_ip for h in rep.hops if h.by_ip]
        ips += [ip for _h, _v, ip in rep.origin_hints if ip]
        ips += [ip for _h, ip in header_ips(rep.hops + rep.xhops)]
        for ip in dict.fromkeys(ips):
            self._ip_record(rep, ip)
        self._ip_api_fill(rep)

    def _ip_api_fill(self, rep: Report) -> None:
        """Posizione da ip-api.com per gli IP pubblici che DB-IP non conosce (se attivo in Config)."""
        missing = [ip for ip, d in rep.ip_info.items() if d["public"] and d.get("lat") is None
                   and not d.get("ip_api_tried")]
        if not (self.ip_api and missing):
            return
        for ip in missing:
            rep.ip_info[ip]["ip_api_tried"] = True
        try:
            from .intel import ip_api_batch
            for ip, r in ip_api_batch(missing).items():
                rep.ip_info[ip].update(lat=r.get("lat"), lon=r.get("lon"), city=r.get("city", ""),
                                       country=r.get("countryCode", ""),
                                       place=", ".join(x for x in (r.get("city"), r.get("countryCode")) if x),
                                       org=rep.ip_info[ip].get("org") or r.get("org") or r.get("isp", ""),
                                       asn=rep.ip_info[ip].get("asn") or (r.get("as") or "").split(" ")[0],
                                       geo_source="ip-api.com")
        except Exception as e:  # noqa: BLE001
            rep.notes.append(f"ip-api.com non raggiungibile: {e}")

    def _node_for(self, rep: Report, nid: str, name: str, ip: str, role: str, hop: int = 0) -> Node:
        n = Node(id=nid, name=name or ip or "?", ip=ip, role=role, hop=hop)
        if ip:
            _fill_node(n, self._ip_record(rep, ip))
        return n

    def _extra_nodes(self, rep: Report) -> None:
        """Tutti gli IP che non sono già un server del percorso: gli altri IP scritti negli header
        (Received / X-Received / X-Originating-IP…) e gli IP dei domini dei link nel corpo."""
        # i server del percorso: completa la posizione arrivata dopo (ip-api, IP del destinatario dal DNS)
        for n in rep.nodes:
            if n.ip and n.lat is None:
                _fill_node(n, rep.ip_info.get(n.ip, {}))
        on_route = {n.ip for n in rep.nodes if n.ip}
        out: list[Node] = []
        by_ip: dict[str, Node] = {}
        for where, ip in header_ips(rep.hops + rep.xhops) + \
                [(f"header {h}", ip) for h, _v, ip in rep.origin_hints if ip]:
            if ip in on_route or _loopback(ip):
                continue
            if ip in by_ip:
                if where not in by_ip[ip].notes:
                    by_ip[ip].notes.append(where)
                continue
            d = rep.ip_info.get(ip) or self._ip_record(rep, ip)
            n = self._node_for(rep, f"h{len(out)}", d.get("ptr") or ip, ip, "header")
            n.notes.append(where)
            by_ip[ip] = n
            out.append(n)
        for host, info in rep.link_hosts.items():
            for ip in info.get("ips", []):
                if ip in by_ip and by_ip[ip].role == "link":
                    if host not in by_ip[ip].name.split(", "):
                        by_ip[ip].name += ", " + host
                    continue
                n = self._node_for(rep, f"l{len(out)}", host, ip, "link")
                n.notes.append(tr("IP del dominio dei link: {a}", a=host))
                if info.get("reputation"):
                    n.reputation = n.reputation or info["reputation"]
                if info.get("lookalike"):
                    n.notes.append(tr("dominio civetta di {a}", a=info['lookalike']))
                if ip in on_route:
                    n.notes.append(tr("è anche un server del percorso"))
                by_ip[ip] = n
                out.append(n)
        rep.extra_nodes = out

    def _nodes(self, rep: Report) -> None:
        """Server del percorso in ordine: chi ha consegnato il primo passaggio, poi ogni ricevente."""
        hops = [h for h in rep.hops if h.from_ip or h.from_helo or h.by_host]
        nodes: list[Node] = []

        def mk(name: str, ip: str, role: str, hop: int) -> Node:
            n = Node(id=f"n{len(nodes)}", name=name or ip or "?", ip=ip, role=role, hop=hop)
            if ip:
                d = self._ip_record(rep, ip)
                n.public = d["public"]
                n.lat, n.lon = d.get("lat"), d.get("lon")
                n.place, n.country = d.get("place", ""), d.get("country", "")
                n.asn, n.org = d.get("asn", ""), d.get("org", "")
                n.rdns = d.get("ptr", "")
                n.reputation = d.get("reputation", "")
            return n

        # client di origine (webmail / script) dagli header X-Originating-IP & C.
        hint_ip = next((ip for _h, _v, ip in rep.origin_hints if ip and R.is_public(ip)), "")
        if hint_ip and not any(h.from_ip == hint_ip for h in hops):
            nodes.append(mk(hint_ip, hint_ip, "origin", 0))
            nodes[-1].notes.append("client che ha scritto l'email (header " +
                                   next(h for h, _v, ip in rep.origin_hints if ip == hint_ip) + ")")
        for i, h in enumerate(hops):
            if i == 0 or not nodes or (h.from_ip and h.from_ip != nodes[-1].ip and not _loopback(h.from_ip) and
                                       not _same_host(h.helo or h.from_rdns, nodes[-1].name)):
                if i > 0:
                    nodes[-1].notes.append("il passaggio successivo arriva da un altro server")
                role = "origin" if i == 0 and not nodes else "relay"
                n = mk(h.from_name, h.from_ip, role, h.index)
                if h.helo and h.from_rdns and not _same_host(h.helo, h.from_rdns):
                    n.notes.append(f"si è presentato come {h.helo}")
                nodes.append(n)
            elif h.from_ip and not nodes[-1].ip and not _loopback(h.from_ip):
                d = mk("", h.from_ip, "", 0)
                nodes[-1].ip, nodes[-1].public, nodes[-1].lat, nodes[-1].lon = d.ip, d.public, d.lat, d.lon
                nodes[-1].place, nodes[-1].country, nodes[-1].asn, nodes[-1].org = d.place, d.country, d.asn, d.org
            by_ip = h.by_ip
            nxt = hops[i + 1] if i + 1 < len(hops) else None
            if not by_ip and nxt is not None and nxt.from_ip and not _loopback(nxt.from_ip) and \
                    _same_host(nxt.from_helo or nxt.from_rdns, h.by_host):
                by_ip = nxt.from_ip
            nodes.append(mk(h.by_host or "?", by_ip, "relay", h.index))
        if nodes:
            nodes[-1].role = "recipient"
            if nodes[0].role != "origin":
                nodes[0].role = "origin"
            # il primo server pubblico dopo l'origine privata è il server di invio
            for n in nodes:
                if n.public:
                    if n.role == "origin" and n is not nodes[0]:
                        break
                    if n.role != "origin" and n.role != "recipient":
                        n.role = "sender"
                    break
        # server senza IP negli header (spesso il destinatario e i suoi server interni): IP dal DNS del nome
        for k, n in enumerate(nodes):
            if n.ip:
                continue
            nm = (n.name or "").strip("[].").lower()
            if not re.search(r"[a-z0-9]", nm):
                n.ip_note = "il Received non dice quale server"
                continue
            if R.valid_ip(nm):
                n.ip_note = "al posto del nome c'è solo un indirizzo della rete interna del provider"
                continue
            from .deep.structure import tld_status
            if nm.startswith("localhost") or nm in ("unknown", "unknown-host"):
                n.ip_note = "il server si è presentato senza un nome vero"
                continue
            if "." not in nm or not re.fullmatch(r"[a-z0-9_.\-]+", nm) or nm.rsplit(".", 1)[-1] in (
                    "internal", "local", "localdomain", "lan", "corp", "intranet", "prod", "cluster") or tld_status(nm) is False:
                n.ip_note = "nome interno del server (non pubblicato nel DNS) e IP non scritto nel Received"
                continue
            if not self.resolver.online:
                n.ip_note = "IP non scritto nel Received: con le query DNS attive si cerca il nome"
                continue
            ips = self.resolver.safe(n.name, "A") or self.resolver.safe(n.name, "AAAA")
            if not ips:
                n.ip_note = "il nome non risulta nel DNS pubblico (server interno) e l'IP non è scritto nel Received"
            if ips:
                d = mk(n.name, ips[0], n.role, n.hop)
                d.id = n.id
                d.notes = n.notes + ["IP trovato nel DNS (non scritto negli header)"]
                nodes[k] = d
        rep.nodes = nodes

    # ------------------------------------------------------------ autenticazione
    def _spf_source(self, rep: Report) -> tuple[str, str, str]:
        """(IP, HELO, da dove viene) da usare per SPF: quello che ha consegnato al confine del destinatario."""
        for _k, v in [(k, v) for k, v in rep.headers if k.lower() == "received-spf"]:
            d = A.parse_received_spf(v)
            ip = R.valid_ip(d.get("client-ip", ""))
            if ip:
                return ip, d.get("helo", ""), "Received-SPF (client-ip)"
        for e in rep.auth_results:
            if e.method == "spf":
                m = re.search(rf"designates ({R.IPV4}|{R.IPV6}) as", e.comment) or \
                    re.search(rf"(?:client-ip|sender IP is)[= ]({R.IPV4}|{R.IPV6})", e.comment, re.I)
                if m and R.valid_ip(m.group(1)):
                    hop = next((h for h in reversed(rep.hops) if h.from_ip == R.valid_ip(m.group(1))), None)
                    return R.valid_ip(m.group(1)), hop.from_helo if hop else "", f"Authentication-Results di {e.authserv}"
        # dall'alto: il primo passaggio da un IP pubblico di un'altra organizzazione
        top = rep.hops[-1] if rep.hops else None
        for h in reversed(rep.hops):
            if not h.from_ip or not R.is_public(h.from_ip):
                continue
            src_dom = org_domain(_host_domain(h.from_rdns or h.from_helo))
            dst_dom = org_domain(_host_domain(h.by_host))
            if src_dom and dst_dom and src_dom == dst_dom and h is not rep.hops[0]:
                continue
            return h.from_ip, h.from_helo, f"Received n.{h.index} (primo IP pubblico esterno dall'alto)"
        _ = top
        return "", "", ""

    def _auth(self, rep: Report, msg) -> None:
        for k, v in rep.headers:
            kl = k.lower()
            if kl in ("authentication-results", "arc-authentication-results", "x-ms-exchange-authentication-results"):
                v2 = re.sub(r"^\s*i=\d+;\s*", "", v) if kl == "arc-authentication-results" else v
                rep.auth_results += A.parse_auth_results(v2, k)
            elif kl == "received-spf":
                rep.received_spf.append(A.parse_received_spf(v))
        rep.spf_ip, rep.spf_helo, rep.spf_ip_source = self._spf_source(rep)
        headers, body = A.split_message(rep.source.raw)
        r = self.resolver
        spf_dom, spf_sender = A.sender_domain(rep.return_path, rep.spf_helo)
        if not r.online:
            rep.spf = A.SpfResult(domain=spf_dom, ip=rep.spf_ip, result="—", reason="DNS disattivato: SPF non verificato")
            rep.dmarc = A.DmarcResult(domain=rep.from_domain, result="—", reason="DNS disattivato")
            rep.dkim = [A.DkimResult(domain=A.parse_tags(A.header_value(h)).get("d", ""),
                                     selector=A.parse_tags(A.header_value(h)).get("s", ""), result="—",
                                     reason="DNS disattivato: firma non verificata")
                        for h in headers if h.name.lower() == "dkim-signature"]
            rep.arc = A.ArcResult()
            return
        if rep.spf_ip:
            rep.spf = A.SpfChecker(r).check(rep.spf_ip, spf_dom, spf_sender, rep.spf_helo)
        else:
            rep.spf = A.SpfResult(domain=spf_dom, result="none",
                                  reason="nessun IP pubblico nei Received: impossibile verificare SPF")
        arrived = max((x.date for x in rep.hops if x.date and not getattr(x, "forged", False)), default=None)
        arrived_ts = arrived.timestamp() if arrived is not None else None
        for h in headers:
            if h.name.lower() == "dkim-signature":
                try:
                    res = A.verify_dkim(headers, body, h, r, at=arrived_ts)
                except Exception as e:  # noqa: BLE001
                    res = A.DkimResult(result="permerror", reason=f"errore: {e}")
                if rep.source.kind == "msg" and res.result == "fail":
                    res.result, res.reason = "neutral", "messaggio ricostruito da .msg: firma non verificabile"
                rep.dkim.append(res)
        rep.dmarc = A.check_dmarc(rep.from_domain, rep.spf, spf_dom, rep.dkim, r)
        try:
            rep.arc = A.verify_arc(headers, body, r)
        except Exception as e:  # noqa: BLE001
            rep.arc = A.ArcResult(reason=f"errore: {e}")

    # ------------------------------------------------------------ DNS
    def _domain_dns(self, rep: Report) -> None:
        r = self.resolver
        doms = [d for d in dict.fromkeys((rep.from_domain, domain_of(rep.reply_to), domain_of(rep.return_path))) if d]
        for d in doms:
            info: dict[str, list[str]] = {}
            for t in ("MX", "A", "AAAA", "NS"):
                try:
                    info[t] = r.query(d, t)
                except DnsError as e:
                    info[t] = [f"errore: {e}"]
            try:
                txt = r.query(d, "TXT")
            except DnsError as e:
                txt = [f"errore: {e}"]
            info["SPF"] = [t for t in txt if t.lower().startswith("v=spf1")]
            info["TXT"] = [t for t in txt if not t.lower().startswith("v=spf1")][:12]
            info["DMARC"] = [t for t in r.safe("_dmarc." + d, "TXT") if t.lower().startswith("v=dmarc")]
            if not info["DMARC"] and org_domain(d) != d:
                info["DMARC"] = [t + "   " + tr("(dal dominio organizzativo)") for t in r.safe("_dmarc." + org_domain(d), "TXT")
                                 if t.lower().startswith("v=dmarc")]
            info["BIMI"] = [t for t in r.safe("default._bimi." + d, "TXT") if t.lower().startswith("v=bimi")]
            info["MTA-STS"] = [t for t in r.safe("_mta-sts." + d, "TXT") if t.lower().startswith("v=sts")]
            info["TLS-RPT"] = [t for t in r.safe("_smtp._tls." + d, "TXT") if t.lower().startswith("v=tlsrpt")]
            rep.domain_dns[d] = info

    def _link_hosts(self, rep: Report) -> None:
        hosts = list(dict.fromkeys(ln.host for ln in rep.content.links if ln.host))[:40]
        for h in hosts:
            d: dict = {"host": h, "org_domain": org_domain(h)}
            if R.valid_ip(h):
                ips = [R.valid_ip(h)]
            elif not self.resolver.online:
                ips = []
                d["note"] = "DNS disattivato: dominio non risolto"
            else:
                ips = self.resolver.ips(h)[:6]
                if not ips:
                    d["note"] = "il dominio non risolve (inesistente o già chiuso)"
            d["ips"] = ips
            for ip in ips:
                info = self._ip_record(rep, ip)
                d.setdefault("places", []).append(info.get("place", ""))
                d.setdefault("orgs", []).append(info.get("org", ""))
            if self.rep is not None:
                rr = self.rep.lookup(h, ips)
                if rr:
                    d["reputation"] = f"{rr[0]} ({rr[1]})"
            la = lookalike(h)
            if la:
                d["lookalike"] = f"{la[1]}"
            rep.link_hosts[h] = d
        for ln in rep.content.links:
            info = rep.link_hosts.get(ln.host)
            if info:
                ln.ips = info.get("ips", [])
                ln.reputation = info.get("reputation", "")


def _fill_node(n: Node, d: dict) -> None:
    n.public = d.get("public", False)
    n.lat, n.lon = d.get("lat"), d.get("lon")
    n.place, n.country = d.get("place", ""), d.get("country", "")
    n.asn, n.org = d.get("asn", ""), d.get("org", "")
    n.rdns = d.get("ptr", "")
    n.reputation = d.get("reputation", "")


_RAW_IP = re.compile(rf"\[(?:IPv6:)?({R.IPV6}|{R.IPV4})\]|(?<![\w.:])({R.IPV4})(?![\w.])|IPv6:({R.IPV6})", re.I)


def header_ips(hops: list) -> list[tuple[str, str]]:
    """(dove, IP) di ogni indirizzo scritto nei Received / X-Received, anche fuori da from/by
    (es. "via", proxy, commenti). In ordine di passaggio, senza ripetizioni per lo stesso header."""
    out: list[tuple[str, str]] = []
    for h in hops:
        seen = set()
        for m in _RAW_IP.finditer(h.raw or ""):
            ip = R.valid_ip(next(g for g in m.groups() if g))
            if ip and ip not in seen:
                seen.add(ip)
                out.append((h.header + (f" n.{h.index}" if h.index else ""), ip))
    return out


def _loopback(ip: str) -> bool:
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return True


def _host_domain(h: str) -> str:
    h = (h or "").strip("[]").lower().rstrip(".")
    return "" if not h or R.valid_ip(h) or "." not in h else h


def _same_host(a: str, b: str) -> bool:
    a, b = (a or "").lower().strip("[]").rstrip("."), (b or "").lower().strip("[]").rstrip(".")
    if not a or not b:
        return False
    return a == b or a.split(".")[0] == b.split(".")[0] and org_domain(a) == org_domain(b)


def build_analyzer(settings, data_dir: str, geo=None, asn=None, rep=None, cloud=None) -> Analyzer:
    """Analizzatore con le impostazioni di Config (DNS online, server, ip-api)."""
    servers = [s for s in re.split(r"[,\s;]+", getattr(settings, "dns_servers", "") or "") if s]
    resolver = Resolver(servers or None, timeout=float(getattr(settings, "dns_timeout", 3) or 3),
                        online=bool(getattr(settings, "online", True)))
    an = Analyzer(geo, asn, rep, resolver, cloud, ip_api=bool(getattr(settings, "ip_api", False)))
    an.settings = settings                      # domini da proteggere (analisi approfondita)
    return an


def aligned_domains(a: str, b: str) -> bool:
    return aligned(a, b)
