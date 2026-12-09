# EmailSnex — percorso dell'email fra i server.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Gli header Received: chi ha passato il messaggio a chi, quando, con quale protocollo.

Ogni server che riceve l'email aggiunge in CIMA un Received, quindi il primo header è l'ultimo
passaggio (la casella del destinatario) e l'ultimo header è il primo (vicino al mittente):

    Received: from A (rdns [IP]) by B with ESMTPS id … for <dest>; data

Qui gli header vengono letti dal basso (ordine cronologico) e diventano una lista di Hop con:
mittente dichiarato (HELO), reverse DNS e IP visti dal server ricevente, server ricevente, protocollo,
TLS, id, destinatario, data e ritardo rispetto al passaggio precedente. Sono riconosciuti i formati di
Postfix, Sendmail, Exim, qmail, Microsoft Exchange / Office 365, Gmail, Zimbra e simili.

Attenzione: solo i Received aggiunti dai server del destinatario sono affidabili; quelli più in
basso li scrive chi ha spedito e possono essere falsi (lo segnalano indicators.py e il ritardo
negativo fra un passaggio e l'altro).
"""
from __future__ import annotations

import datetime as dt
import email.utils
import ipaddress
import re
from dataclasses import dataclass, field

IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
IPV6 = r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:%\w+)?"
IP_RE = re.compile(rf"(?:IPv6:)?({IPV6}|{IPV4})")
BRACKET_IP = re.compile(rf"\[(?:IPv6:)?({IPV6}|{IPV4})\]")
HOST_RE = r"[A-Za-z0-9_\-\.\[\]:]+"
KEYWORDS = ("from", "by", "via", "with", "id", "for")


@dataclass
class Hop:
    index: int = 0                  # 1 = primo passaggio (vicino al mittente)
    raw: str = ""
    header: str = "Received"        # Received, X-Received
    from_helo: str = ""             # nome dichiarato dal server che ha consegnato (HELO/EHLO)
    from_rdns: str = ""             # reverse DNS dell'IP, come scritto dal server ricevente
    from_ip: str = ""               # IP che ha consegnato il messaggio
    by_host: str = ""               # server che ha ricevuto
    by_ip: str = ""                 # (alcuni server, es. Exchange, scrivono anche il loro IP)
    protocol: str = ""              # SMTP, ESMTP, ESMTPS, ESMTPSA, LMTP, HTTP, mapi…
    tls: str = ""                   # TLS1.2 / TLS1.3 / cipher, se dichiarato
    id: str = ""
    for_addr: str = ""
    envelope_from: str = ""
    software: str = ""              # Postfix, Exim 4.96, Microsoft SMTP Server…
    date: dt.datetime | None = None
    date_raw: str = ""
    delay: float | None = None      # secondi dal passaggio precedente (None = non calcolabile)
    notes: list[str] = field(default_factory=list)
    forged: bool = False            # scritto dal mittente fra i suoi header (non da un server): escluso dai ritardi

    @property
    def helo(self) -> str:
        """Il nome dichiarato (anche quando la riga "from" contiene solo l'IP e il nome sta in helo=)."""
        for n in self.notes:
            if n.startswith("HELO "):
                return n[5:]
        return self.from_helo

    @property
    def from_name(self) -> str:
        h = self.helo
        return self.from_rdns or (h if not h.startswith("[") else "") or self.from_ip or h or "?"

    @property
    def encrypted(self) -> bool:
        p = self.protocol.upper()
        return bool(self.tls) or p.endswith("S") or p.endswith("SA") or "TLS" in p or p in ("HTTPS",)

    @property
    def authenticated(self) -> bool:
        return self.protocol.upper().endswith("A") and self.protocol.upper().startswith(("ESMTP", "SMTP", "LMTP"))

    def as_dict(self) -> dict:
        d = {k: getattr(self, k) for k in ("index", "header", "from_helo", "from_rdns", "from_ip", "by_host", "by_ip",
                                           "protocol", "tls", "id", "for_addr", "envelope_from", "software", "date_raw",
                                           "delay", "notes", "raw")}
        d["date"] = self.date.isoformat() if self.date else None
        if self.forged:
            d["forged"] = True
        d["encrypted"] = self.encrypted
        return d


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        return a.is_global
    except ValueError:
        return False


def valid_ip(s: str) -> str:
    s = (s or "").strip().strip("[]")
    if s.lower().startswith("ipv6:"):
        s = s[5:]
    try:
        return str(ipaddress.ip_address(s.split("%")[0]))
    except ValueError:
        return ""


def unfold(v: str) -> str:
    return re.sub(r"\s+", " ", (v or "").replace("\r", " ").replace("\n", " ")).strip()


def parse_date(s: str) -> dt.datetime | None:
    s = unfold(s)
    if not s:
        return None
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s)          # (PST), (UTC)
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        m = re.search(r"(\d{1,2} \w{3} \d{4} \d{1,2}:\d{2}(?::\d{2})?(?: [+-]\d{4})?)", s)
        if m:
            try:
                d = email.utils.parsedate_to_datetime(m.group(1))
            except (TypeError, ValueError, IndexError):
                d = None
    if d is not None and d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def _strip_comments(s: str) -> tuple[str, list[str]]:
    """Separa i commenti (anche annidati) dal resto: 'from a (b [1.2.3.4]) by c' -> ('from a  by c', ['b [1.2.3.4]'])."""
    out, comments, depth, cur = [], [], 0, ""
    for ch in s:
        if ch == "(":
            if depth == 0:
                cur = ""
            else:
                cur += ch
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                comments.append(cur)
                out.append(" ")
            else:
                cur += ch
        elif depth:
            cur += ch
        else:
            out.append(ch)
    if depth and cur:
        comments.append(cur)
    return "".join(out), comments


def parse_received(value: str, header: str = "Received") -> Hop:
    raw = unfold(value)
    h = Hop(raw=raw, header=header)
    body, _sep, date = raw.rpartition(";")
    if not _sep:
        body, date = raw, ""
    h.date_raw = date.strip()
    h.date = parse_date(date)
    plain, comments = _strip_comments(body)
    # sezioni: from … by … via … with … id … for …  (nella parte senza commenti)
    tokens = re.split(r"\s+", plain.strip())
    sect: dict[str, list[str]] = {}
    cur = None
    for t in tokens:
        if t.lower() in KEYWORDS and t.lower() not in sect:
            cur = t.lower()
            sect[cur] = []
        elif cur:
            sect[cur].append(t)
    get = lambda k: " ".join(sect.get(k, [])).strip()  # noqa: E731
    from_s, by_s = get("from"), get("by")
    h.from_helo = from_s.split(" ")[0] if from_s else ""
    h.by_host = by_s.split(" ")[0] if by_s else ""
    h.protocol = get("with").split(" ")[0] if get("with") else ""
    h.id = get("id").split(" ")[0].strip(";") if get("id") else ""
    h.for_addr = get("for").split(" ")[0].strip("<>;") if get("for") else ""
    # commenti: dove stanno rDNS e IP. Il commento subito dopo "from X" descrive il mittente;
    # quello dopo "by Y" (Exchange: "by Y (10.1.2.3)") il ricevente.
    from_cs, by_comment, other = [], "", []
    pos = 0
    i_from = body.lower().find("from ")
    m_by = re.search(r"\bby\s", body, re.I)
    i_by = m_by.start() if m_by else -1
    for c in comments:
        j = body.find("(" + c, pos)
        if j < 0:
            other.append(c)
            continue
        pos = j + len(c)
        if i_from >= 0 and j > i_from and (i_by < 0 or j < i_by):
            from_cs.append(c)
        elif i_by >= 0 and j > i_by and not by_comment and _is_host_comment(c):
            by_comment = c
        else:
            other.append(c)
    if h.from_helo.startswith("["):
        h.from_ip = valid_ip(h.from_helo)
    fc = " ".join(from_cs)
    if fc:
        m = BRACKET_IP.search(fc)
        ip = valid_ip(m.group(1)) if m else ""
        if not ip:
            for m2 in IP_RE.finditer(fc):
                ip = valid_ip(m2.group(1))
                if ip:
                    break
        if ip:
            h.from_ip = ip
        name = re.sub(r"\[[^\]]*\]", " ", fc)
        helo = re.search(r"\b(?:helo|ehlo)\s*[= ]\s*([^\s)\]]+)", name, re.I)
        name = re.sub(r"\b(?:helo|ehlo)\s*[= ]\s*\S+", " ", name, flags=re.I)
        name = re.sub(r"\b(port|ident|authenticated|sender|user|uid)\s*=?\s*\S*", " ", name, flags=re.I)
        cand = [w.strip(".,;") for w in name.split() if "." in w and "@" not in w and not valid_ip(w.strip(".,;"))]
        if cand and cand[0].lower() not in ("unknown",):
            h.from_rdns = cand[0].rstrip(".")
        if helo:
            if not h.from_helo or h.from_helo.startswith("[") or h.from_helo.lower() == "unknown":
                if h.from_helo.lower() == "unknown":
                    h.from_helo = helo.group(1)
                else:
                    h.notes.append(f"HELO {helo.group(1)}")
    if not h.from_ip and from_s:
        m = IP_RE.search(from_s)
        if m:
            h.from_ip = valid_ip(m.group(1))
    if by_comment:
        m = IP_RE.search(by_comment)
        if m:
            h.by_ip = valid_ip(m.group(1))
    allc = " ".join(comments)
    m = re.search(r"envelope-from\s*<?([^>\s)]+)>?", allc, re.I)
    if m:
        h.envelope_from = m.group(1)
    m = re.search(r"version=(TLS\S*|SSL\S*)[, ]+cipher=(\S+?)[,;)\s]", allc + " ", re.I) or \
        re.search(r"(TLSv?1(?:[._]\d)?)\s+with\s+cipher\s+(\S+)", allc, re.I)
    if m:
        h.tls = f"{m.group(1).replace('_', '.')} {m.group(2)}"
    else:
        m = re.search(r"\b(TLSv?1(?:[._]\d)?)\b(?:[: ,]+(\S+?)(?:[:\s,;)]|$))?", allc, re.I)
        if m:
            h.tls = m.group(1).replace("_", ".") + (f" {m.group(2)}" if m.group(2) and "_" in m.group(2) else "")
    for pat, name in ((r"Microsoft SMTP Server", "Microsoft SMTP Server"), (r"Postfix", "Postfix"),
                      (r"Exim\s*[\d.]*", None), (r"qmail\s*[\d.]*", None), (r"Sendmail\s*[\d./]*", None),
                      (r"Zimbra", "Zimbra"), (r"Google Transport Security", "Google"), (r"MDaemon\s*[\d.]*", None),
                      (r"Haraka[/\s\d.]*", None), (r"Amazon SES", "Amazon SES"), (r"Proofpoint", "Proofpoint"),
                      (r"Mimecast", "Mimecast")):
        m = re.search(pat, raw, re.I)
        if m:
            h.software = name or m.group(0).strip()
            break
    if h.protocol.lower() in ("local", "mapi", "http", "https") and not h.from_ip:
        h.notes.append("consegna interna / da client")
    if not h.date:
        h.notes.append("data assente o non leggibile")
    return h


def _is_host_comment(c: str) -> bool:
    return bool(IP_RE.search(c)) or bool(re.match(r"^\s*[\w.-]+\.\w+\s*$", c))


def parse_chain(msg) -> list[Hop]:
    """I Received del messaggio in ordine cronologico, con i ritardi fra un passaggio e l'altro."""
    values = msg.get_all("Received") or []
    hops = [parse_received(str(v)) for v in values]
    # i server aggiungono i Received sempre in cima: uno scritto dopo From/To/Subject/Date/Message-ID è del mittente
    try:
        names = [k.lower() for k in msg.keys()]
        first = next((i for i, n in enumerate(names) if n in ("from", "to", "subject", "date", "message-id", "cc")), None)
        if first is not None:
            pos = [i for i, n in enumerate(names) if n == "received"]
            for h, p in zip(hops, pos):
                if p > first:
                    h.forged = True
                    h.notes.append("scritto dal mittente fra gli header del messaggio: Received falso")
    except Exception:  # noqa: BLE001
        pass
    hops.reverse()
    prev = None
    for i, h in enumerate(hops, start=1):
        h.index = i
        if h.forged:
            continue
        if h.date and prev is not None and prev.date:
            h.delay = (h.date - prev.date).total_seconds()
            if h.delay < -60:
                h.notes.append("data precedente al passaggio prima: orologio sbagliato o header falso")
        if h.date:
            prev = h
    return hops


def x_received(msg) -> list[Hop]:
    out = [parse_received(str(v), "X-Received") for v in (msg.get_all("X-Received") or [])]
    out.reverse()
    return out


def total_delay(hops: list[Hop]) -> float | None:
    dated = [h.date for h in hops if h.date and not getattr(h, "forged", False)]
    if len(dated) < 2:
        return None
    return (dated[-1] - dated[0]).total_seconds()


def fmt_delay(sec: float | None) -> str:
    if sec is None:
        return "—"
    neg = sec < 0
    s = abs(sec)
    if s < 1:
        txt = "<1 s"
    elif s < 60:
        txt = f"{s:.0f} s"
    elif s < 3600:
        txt = f"{int(s // 60)} min {int(s % 60)} s" if s < 600 else f"{int(s // 60)} min"
    elif s < 86400:
        txt = f"{int(s // 3600)} h {int(s % 3600 // 60)} min"
    else:
        txt = f"{s / 86400:.1f} giorni"
    return ("-" if neg else "") + txt


ORIGIN_HEADERS = ("X-Originating-IP", "X-Sender-IP", "X-Source-IP", "X-Client-IP", "X-Real-IP", "X-Forwarded-For",
                  "X-Originating-Client-IP", "X-MS-Exchange-Organization-OriginalClientIPAddress", "X-AntiAbuse",
                  "X-Get-Message-Sender-Via", "X-Authenticated-Sender", "X-Mailgun-Sending-Ip", "X-SG-EID",
                  "X-Spam-Source", "X-YMail-OSG", "X-Php-Originating-Script", "X-Source", "X-Source-Args")


def origin_hints(msg) -> list[tuple[str, str, str]]:
    """(header, valore, IP trovato) degli header che rivelano il client o lo script che ha spedito."""
    out = []
    for name in ORIGIN_HEADERS:
        for v in msg.get_all(name) or []:
            v = unfold(str(v))
            m = IP_RE.search(v)
            out.append((name, v[:300], valid_ip(m.group(1)) if m else ""))
    return out
