# EmailSnex — risolutore DNS.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Query DNS per l'analisi (TXT per SPF/DKIM/DMARC, MX, A/AAAA, PTR, NS, DNSBL).

Tre modi, nell'ordine:
  1. dnspython, se installato e se in Config non ci sono server: usa i DNS di Windows, tenendo solo
     quelli che rispondono davvero (le schede non attive restano elencate e fanno solo perdere tempo);
  2. client DNS minimale in Python puro (UDP, TCP se la risposta è troncata) verso i server di Config
     (predefiniti 1.1.1.1 e 8.8.8.8);
  3. DNS-over-HTTPS (Cloudflare, poi Google) se l'UDP verso l'esterno è bloccato.

Ogni domanda finisce nel registro `log` (scheda DNS) con risposta, errore e tempo. Le risposte sono
memorizzate per la durata dell'analisi. `online=False` disattiva tutto (analisi solo offline).
"""
from __future__ import annotations

import ipaddress
import json
import random
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
DEFAULT_SERVERS = ("1.1.1.1", "8.8.8.8")
DOH_URLS = ("https://cloudflare-dns.com/dns-query?name={n}&type={t}", "https://dns.google/resolve?name={n}&type={t}")


class DnsError(Exception):
    """Errore temporaneo (timeout, SERVFAIL, rete): diverso da 'il nome non esiste'."""


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


# ------------------------------------------------------------------ client minimale (RFC 1035)
def _qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            b = label.encode("idna") if not label.isascii() else label.encode()
            out += bytes([len(b)]) + b
    return out + b"\x00"


def _read_name(buf: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(buf):
            raise DnsError("risposta DNS troncata")
        n = buf[off]
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            hops += 1
            if hops > 40:
                raise DnsError("puntatori DNS in ciclo")
            continue
        if n == 0:
            if not jumped:
                end = off + 1
            break
        labels.append(buf[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(labels), end


def _parse(buf: bytes, qid: int) -> tuple[int, bool, list[tuple[int, str]]]:
    if len(buf) < 12:
        raise DnsError("risposta DNS troppo corta")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", buf[:12])
    if rid != qid:
        raise DnsError("id della risposta diverso")
    rcode, tc = flags & 0xF, bool(flags & 0x0200)
    off = 12
    for _ in range(qd):
        _n, off = _read_name(buf, off)
        off += 4
    out = []
    for _ in range(an):
        _n, off = _read_name(buf, off)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        rd = buf[off:off + rdlen]
        if rtype == 1 and rdlen == 4:
            out.append((rtype, socket.inet_ntoa(rd)))
        elif rtype == 28 and rdlen == 16:
            out.append((rtype, str(ipaddress.IPv6Address(rd))))
        elif rtype in (2, 5, 12):
            out.append((rtype, _read_name(buf, off)[0]))
        elif rtype == 15:
            pref = struct.unpack("!H", rd[:2])[0]
            out.append((rtype, f"{pref} {_read_name(buf, off + 2)[0]}"))
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rd):
                ln = rd[i]
                parts.append(rd[i + 1:i + 1 + ln].decode("utf-8", errors="replace"))
                i += 1 + ln
            out.append((rtype, "".join(parts)))
        elif rtype == 6:
            mname, o2 = _read_name(buf, off)
            rname, o2 = _read_name(buf, o2)
            out.append((rtype, f"{mname} {rname}"))
        off += rdlen
    return rcode, tc, out


def _raw_query(name: str, rtype: int, server: str, timeout: float) -> tuple[int, list[tuple[int, str]]]:
    qid = random.randint(0, 0xFFFF)
    msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _qname(name) + struct.pack("!HH", rtype, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(msg, (server, 53))
        deadline = time.monotonic() + timeout
        while True:
            data, _addr = s.recvfrom(4096)
            if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == qid:
                break
            if time.monotonic() > deadline:
                raise socket.timeout()
    rcode, tc, ans = _parse(data, qid)
    if tc:                                          # troncata: si ripete in TCP
        with socket.create_connection((server, 53), timeout=timeout) as s:
            s.sendall(struct.pack("!H", len(msg)) + msg)
            ln = struct.unpack("!H", _recv_all(s, 2))[0]
            rcode, _tc, ans = _parse(_recv_all(s, ln), qid)
    return rcode, ans


def _recv_all(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DnsError("connessione DNS chiusa")
        buf += chunk
    return buf


def _doh_query(name: str, rtype: str, timeout: float) -> tuple[int, list[tuple[int, str]]]:
    last: Exception | None = None
    for url in DOH_URLS:
        try:
            req = urllib.request.Request(url.format(n=urllib.parse.quote(name), t=rtype),
                                         headers={"accept": "application/dns-json", "User-Agent": "EmailSnex"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.loads(r.read().decode("utf-8", errors="replace"))
            out = []
            for a in d.get("Answer", []) or []:
                t, data = int(a.get("type", 0)), str(a.get("data", ""))
                if t == 16:
                    data = _unquote_txt(data)
                if t in (2, 5, 12, 15):
                    data = data.rstrip(".")
                out.append((t, data))
            return int(d.get("Status", 2)), out
        except Exception as e:  # noqa: BLE001
            last = e
    raise DnsError(f"DoH non raggiungibile: {last}")


def _unquote_txt(s: str) -> str:
    """'"v=spf1 " "include:x ~all"' -> 'v=spf1 include:x ~all'."""
    s = s.strip()
    if not s.startswith('"'):
        return s
    parts, cur, inq, esc = [], "", False, False
    for ch in s:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            if inq:
                parts.append(cur)
                cur = ""
            inq = not inq
        elif inq:
            cur += ch
    return "".join(parts)


# ------------------------------------------------------------------ risolutore
def _alive(servers: list[str], timeout: float) -> list[str]:
    """I server (nell'ordine dato) che rispondono a una domanda di prova entro `timeout`."""
    ok: dict[str, bool] = {}

    def probe(server: str) -> None:
        try:
            _raw_query("example.com", 1, server, timeout)
            ok[server] = True
        except Exception:  # noqa: BLE001 - timeout, rete irraggiungibile, risposta illeggibile
            ok[server] = False
    threads = [threading.Thread(target=probe, args=(x,), daemon=True) for x in servers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 0.5)
    return [x for x in servers if ok.get(x)]


class Resolver:
    def __init__(self, servers: list[str] | tuple[str, ...] | None = None, timeout: float = 3.0,
                 online: bool = True, use_dnspython: bool = True):
        self.servers = [s.strip() for s in (servers or []) if s and s.strip()]
        self.timeout = timeout
        self.online = online
        self.log: list[dict] = []
        self._cache: dict[tuple[str, str], list[str] | DnsError] = {}
        self._lock = threading.Lock()
        self._mode = ""
        self._dp = None
        if use_dnspython and not self.servers:
            try:
                import dns.resolver  # type: ignore

                self._dp = dns.resolver.Resolver()
                self._dp.lifetime = timeout * 2
                self._dp.timeout = timeout
                self._mode = "dnspython (resolver di sistema)"
            except Exception:  # noqa: BLE001 - dnspython assente o configurazione non leggibile
                self._dp = None
        if not self._mode:
            self.servers = self.servers or list(DEFAULT_SERVERS)
            self._mode = "UDP " + ", ".join(self.servers)
        self._udp_dead = False
        self._probed = False
        self._probe_lock = threading.Lock()

    @property
    def mode(self) -> str:
        return self._mode if self.online else "disattivato (solo offline)"

    def query(self, name: str, rtype: str = "A") -> list[str]:
        """Risposte come stringhe ([] = il nome o il tipo non esiste). DnsError = errore temporaneo."""
        name = (name or "").strip().rstrip(".").lower()
        rtype = rtype.upper()
        if not name:
            return []
        key = (name, rtype)
        with self._lock:
            hit = self._cache.get(key)
        if hit is not None:
            if isinstance(hit, DnsError):
                raise hit
            return hit
        if not self.online:
            raise DnsError("DNS disattivato")
        t0 = time.monotonic()
        res: list[str] | DnsError
        try:
            res = self._query(name, rtype)
        except DnsError as e:
            res = e
        except Exception as e:  # noqa: BLE001
            res = DnsError(str(e) or type(e).__name__)
        ms = int((time.monotonic() - t0) * 1000)
        with self._lock:
            self._cache[key] = res
            self.log.append({"name": name, "type": rtype, "answers": [] if isinstance(res, DnsError) else res,
                             "error": str(res) if isinstance(res, DnsError) else "", "ms": ms})
        if isinstance(res, DnsError):
            raise res
        return res

    def safe(self, name: str, rtype: str = "A") -> list[str]:
        try:
            return self.query(name, rtype)
        except DnsError:
            return []

    def _probe(self) -> None:
        """Alla prima domanda prova in parallelo i server DNS del sistema e tiene solo quelli che
        rispondono. Windows elenca anche i DNS di schede non attive (rete cellulare, hotspot vecchi):
        dnspython li proverebbe per primi e finirebbe il tempo prima di arrivare a quello buono."""
        with self._probe_lock:             # le altre domande aspettano la fine della prova
            if self._probed:
                return
            if self._dp is not None:
                candidates = [str(x) for x in self._dp.nameservers]
            else:
                candidates = list(self.servers)
            alive = _alive(candidates, min(2.0, self.timeout))
            if alive:
                if self._dp is not None:
                    self._dp.nameservers = alive
                    self._mode = "dnspython · " + ", ".join(alive)
                else:
                    self.servers = alive
                    self._mode = "UDP " + ", ".join(alive)
                self._probed = True
                return
            fallback = _alive([x for x in DEFAULT_SERVERS if x not in candidates], min(2.0, self.timeout))
            if fallback:
                self._dp = None
                self.servers = fallback
                self._mode = "UDP " + ", ".join(fallback) + " (i DNS del sistema non rispondono)"
            else:
                self._dp = None
                self._udp_dead = True
                self._mode = "DNS-over-HTTPS (UDP 53 non raggiungibile)"
            self._probed = True

    def _query(self, name: str, rtype: str) -> list[str]:
        want = TYPES[rtype]
        if not self._probed:
            self._probe()
        if self._dp is not None:
            import dns.exception  # type: ignore
            import dns.resolver  # type: ignore
            try:
                ans = self._dp.resolve(name, rtype, raise_on_no_answer=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except dns.resolver.NoNameservers as e:
                raise DnsError("SERVFAIL") from e
            except dns.exception.Timeout as e:
                raise DnsError("timeout") from e
            out = []
            for r in ans:
                if rtype == "TXT":
                    out.append(b"".join(r.strings).decode("utf-8", errors="replace"))
                elif rtype == "MX":
                    out.append(f"{r.preference} {str(r.exchange).rstrip('.')}")
                else:
                    out.append(str(r).rstrip("."))
            return out
        rcode, ans = -1, []
        if not self._udp_dead:
            errors = 0
            for server in self.servers:
                try:
                    rcode, ans = _raw_query(name, want, server, self.timeout)
                    break
                except (OSError, socket.timeout, DnsError):
                    errors += 1
            if errors == len(self.servers):
                self._udp_dead = True              # UDP 53 bloccato: da qui in poi DoH
                self._mode = "DNS-over-HTTPS (UDP 53 non raggiungibile)"
        if self._udp_dead:
            rcode, ans = _doh_query(name, rtype, self.timeout * 2)
        if rcode == 3:                              # NXDOMAIN
            return []
        if rcode not in (0,):
            raise DnsError({2: "SERVFAIL", 5: "REFUSED"}.get(rcode, f"rcode {rcode}"))
        return [v for t, v in ans if t == want]

    # ------------------------------------------------------------ comodità
    def ips(self, host: str) -> list[str]:
        return self.safe(host, "A") + self.safe(host, "AAAA")

    def ptr(self, ip: str) -> str:
        try:
            r = self.safe(reverse_name(ip), "PTR")
        except ValueError:
            return ""
        return r[0] if r else ""

    def txt(self, name: str) -> list[str]:
        return self.query(name, "TXT")

    def mx(self, domain: str) -> list[tuple[int, str]]:
        out = []
        for r in self.safe(domain, "MX"):
            p, _s, h = r.partition(" ")
            try:
                out.append((int(p), h.rstrip(".")))
            except ValueError:
                pass
        return sorted(out)
