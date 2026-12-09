# EmailSnex — autenticazione: SPF, DKIM, DMARC, ARC.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Verifica indipendente dell'autenticazione del mittente, più la lettura di quella dichiarata.

* SPF (RFC 7208)   l'IP che ha consegnato al primo server del destinatario è autorizzato dal dominio
                   della busta (Return-Path)? Valutazione completa del record con include, redirect,
                   a, mx, ptr, exists, ip4/ip6, macro e limite di 10 lookup.
* DKIM (RFC 6376)  ogni DKIM-Signature viene verificata davvero: chiave pubblica dal DNS
                   (selettore._domainkey.dominio), hash del corpo, firma RSA (Python puro, o
                   'cryptography' se c'è) o Ed25519 (serve 'cryptography').
* DMARC (RFC 7489) record _dmarc, allineamento SPF/DKIM con il dominio del From, politica.
* ARC (RFC 8617)   catena ARC-Seal / ARC-Message-Signature / ARC-Authentication-Results:
                   istanze, cv= e verifica delle firme.
* Authentication-Results e Received-SPF scritti dai server di passaggio (quello che hanno visto loro).

Il messaggio deve essere quello originale (.eml): un .msg ricostruito non ha più il corpo identico
byte per byte e il DKIM risulta "corpo modificato".
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import time
from dataclasses import dataclass, field

from .dnsq import DnsError, Resolver, reverse_name
from .domains import aligned, domain_of, org_domain

# ====================================================================== header grezzi
@dataclass
class RawHeader:
    name: str
    raw: bytes          # "Nome: valore\r\n" con le eventuali righe di continuazione, CRLF


def split_message(raw: bytes) -> tuple[list[RawHeader], bytes]:
    """Header grezzi (in ordine) e corpo, con i fine riga normalizzati a CRLF."""
    data = re.sub(rb"(?<!\r)\n", b"\r\n", raw)
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        head, body = data, b""
    out: list[RawHeader] = []
    for line in re.split(rb"\r\n(?![ \t])", head):
        if not line:
            continue
        name = line.split(b":", 1)[0].strip().decode("latin-1")
        out.append(RawHeader(name, line + b"\r\n"))
    return out, body


def header_value(h: RawHeader) -> str:
    v = h.raw.split(b":", 1)[1] if b":" in h.raw else b""
    return re.sub(r"\s+", " ", v.decode("utf-8", errors="replace")).strip()


def parse_tags(value: str) -> dict[str, str]:
    tags = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = re.sub(r"\s+", "", v) if k.strip().lower() in ("b", "bh", "p", "h") else v.strip()
    return tags


# ====================================================================== RSA in Python puro
_DIGESTINFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}


def _der_read(buf: bytes, off: int) -> tuple[int, int, int]:
    """(tag, inizio del contenuto, lunghezza) dell'elemento DER in off."""
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, off, ln


def rsa_public_key(der: bytes) -> tuple[int, int]:
    """(n, e) da SubjectPublicKeyInfo o da RSAPublicKey (PKCS#1)."""
    tag, off, ln = _der_read(der, 0)
    if tag != 0x30:
        raise ValueError("chiave non DER")
    t2, o2, l2 = _der_read(der, off)
    if t2 == 0x30:                                   # SubjectPublicKeyInfo: algoritmo, poi BIT STRING
        t3, o3, l3 = _der_read(der, o2 + l2)
        if t3 != 0x03:
            raise ValueError("chiave senza BIT STRING")
        return rsa_public_key(der[o3 + 1:o3 + l3])
    if t2 != 0x02:
        raise ValueError("chiave RSA non valida")
    n = int.from_bytes(der[o2:o2 + l2], "big")
    t3, o3, l3 = _der_read(der, o2 + l2)
    e = int.from_bytes(der[o3:o3 + l3], "big")
    return n, e


def rsa_verify(pub_der: bytes, signature: bytes, digest: bytes, hash_name: str) -> tuple[bool, int]:
    """Verifica PKCS#1 v1.5. Ritorna (valida, bit della chiave)."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import padding, utils  # type: ignore
        from cryptography.exceptions import InvalidSignature  # type: ignore

        try:
            key = serialization.load_der_public_key(pub_der)
        except ValueError:
            n, e = rsa_public_key(pub_der)
            from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers  # type: ignore
            key = RSAPublicNumbers(e, n).public_key()
        algo = hashes.SHA256() if hash_name == "sha256" else hashes.SHA1()
        try:
            key.verify(signature, digest, padding.PKCS1v15(), utils.Prehashed(algo))
            return True, key.key_size
        except InvalidSignature:
            return False, key.key_size
    except ImportError:
        pass
    n, e = rsa_public_key(pub_der)
    k = (n.bit_length() + 7) // 8
    m = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    expected = _DIGESTINFO[hash_name] + digest
    ok = m.startswith(b"\x00\x01") and m.endswith(b"\x00" + expected) and set(m[2:k - len(expected) - 1]) == {0xFF}
    return ok, n.bit_length()


def ed25519_verify(pub: bytes, signature: bytes, data: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore
    from cryptography.exceptions import InvalidSignature  # type: ignore

    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(signature, data)
        return True
    except InvalidSignature:
        return False


# ====================================================================== DKIM
def canon_body(body: bytes, mode: str, length: int | None = None) -> bytes:
    if mode == "relaxed":
        lines = body.split(b"\r\n")
        lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in lines]
        body = b"\r\n".join(lines)
        body = re.sub(rb"(\r\n)*$", b"", body)
        body = body + b"\r\n" if body else b""
    else:
        body = re.sub(rb"(\r\n)*$", b"", body) + b"\r\n"
    return body[:length] if length is not None else body


def canon_header(h: RawHeader, mode: str) -> bytes:
    if mode == "relaxed":
        name, _sep, value = h.raw.partition(b":")
        value = re.sub(rb"\r\n", b"", value)
        value = re.sub(rb"[ \t]+", b" ", value).strip(b" \t")
        return name.strip().lower() + b":" + value + b"\r\n"
    return h.raw


def _strip_b(raw: bytes) -> bytes:
    """Svuota il valore di b= (non bh=) mantenendo il resto identico."""
    return re.sub(rb"(^|[;:\s])(b[ \t\r\n]*=)[^;]*", lambda m: m.group(1) + m.group(2), raw, count=1)


def pick_headers(headers: list[RawHeader], names: list[str], exclude: RawHeader | None = None) -> list[RawHeader]:
    """Gli header da firmare: per ogni nome in h=, l'istanza successiva partendo dal basso."""
    used: dict[str, int] = {}
    out = []
    for n in names:
        ln = n.strip().lower()
        if not ln:
            continue
        cands = [h for h in headers if h.name.lower() == ln and h is not exclude]
        k = used.get(ln, 0)
        if k < len(cands):
            out.append(cands[len(cands) - 1 - k])
            used[ln] = k + 1
    return out


@dataclass
class DkimResult:
    domain: str = ""
    selector: str = ""
    algorithm: str = ""
    canon: str = ""
    headers: list[str] = field(default_factory=list)
    identity: str = ""
    result: str = "none"            # pass, fail, neutral, temperror, permerror, policy
    reason: str = ""
    key_bits: int = 0
    body_ok: bool | None = None
    signed_at: str = ""
    expires: str = ""
    length: int | None = None
    header: str = "DKIM-Signature"
    instance: int = 0               # ARC
    key_record: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def _fetch_key(resolver: Resolver, selector: str, domain: str) -> tuple[dict | None, str, str]:
    """(tag della chiave, record, errore)."""
    name = f"{selector}._domainkey.{domain}"
    try:
        recs = resolver.query(name, "TXT")
    except DnsError as e:
        return None, "", f"temperror: DNS {e}"
    recs = [r for r in recs if "p=" in r]
    if not recs:
        return None, "", f"permerror: chiave {name} non trovata nel DNS"
    rec = recs[0]
    tags = parse_tags(rec)
    return tags, rec, ""


def verify_dkim(headers: list[RawHeader], body: bytes, sig: RawHeader, resolver: Resolver,
                header_name: str = "DKIM-Signature", at: float | None = None) -> DkimResult:
    """`at` = quando l'email è arrivata (epoch): la scadenza x= si confronta con l'arrivo, non con oggi."""
    tags = parse_tags(header_value(sig))
    r = DkimResult(domain=tags.get("d", "").lower(), selector=tags.get("s", ""), algorithm=tags.get("a", ""),
                   canon=tags.get("c", "simple/simple"), headers=[x for x in tags.get("h", "").split(":") if x],
                   identity=tags.get("i", ""), header=header_name)
    if tags.get("i") and header_name == "ARC-Message-Signature":
        r.instance = int(re.sub(r"\D", "", tags.get("i", "0")) or 0)
        r.identity = ""
    if tags.get("t", "").isdigit():
        r.signed_at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(tags["t"])))
    if tags.get("x", "").isdigit():
        r.expires = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(tags["x"])))
    if tags.get("l", "").isdigit():
        r.length = int(tags["l"])
    missing = [t for t in ("a", "b", "bh", "d", "h", "s") if not tags.get(t)]
    if missing:
        r.result, r.reason = "permerror", "tag mancanti: " + ", ".join(missing)
        return r
    if "from" not in [x.strip().lower() for x in r.headers] and header_name == "DKIM-Signature":
        r.result, r.reason = "permerror", "la firma non copre l'header From"
        return r
    algo = r.algorithm.lower()
    if algo not in ("rsa-sha256", "rsa-sha1", "ed25519-sha256"):
        r.result, r.reason = "permerror", f"algoritmo non supportato: {algo}"
        return r
    hname = "sha1" if algo.endswith("sha1") else "sha256"
    hcanon, _s, bcanon = (r.canon.lower() + "/simple").split("/")[:3] if "/" in r.canon else (r.canon.lower(), "", "simple")
    if "/" in r.canon:
        hcanon, bcanon = r.canon.lower().split("/", 1)
    # corpo
    cb = canon_body(body, bcanon, r.length)
    bh = base64.b64encode(hashlib.new(hname, cb).digest()).decode()
    r.body_ok = bh == tags["bh"]
    # chiave
    key, rec, err = _fetch_key(resolver, r.selector, r.domain)
    r.key_record = rec[:300]
    if key is None:
        r.result, r.reason = err.split(":", 1)[0], err.split(":", 1)[1].strip()
        return r
    if not key.get("p"):
        r.result, r.reason = "permerror", "chiave revocata (p= vuoto)"
        return r
    if "y" in key.get("t", "").split(":"):
        r.reason = "dominio in modalità test (t=y)"
    # header firmati + la firma stessa con b= vuoto
    data = b"".join(canon_header(h, hcanon) for h in pick_headers(headers, r.headers, exclude=sig))
    me = RawHeader(sig.name, _strip_b(sig.raw))
    data += canon_header(me, hcanon).rstrip(b"\r\n")
    try:
        signature = base64.b64decode(tags["b"] + "===")
        pub = base64.b64decode(key["p"] + "===")
    except (ValueError, base64.binascii.Error):
        r.result, r.reason = "permerror", "firma o chiave non in base64"
        return r
    try:
        if algo.startswith("ed25519"):
            try:
                ok = ed25519_verify(pub, signature, hashlib.sha256(data).digest())
            except ImportError:
                r.result, r.reason = "neutral", "Ed25519: per verificarla serve 'pip install cryptography'"
                return r
            r.key_bits = 256
        else:
            ok, r.key_bits = rsa_verify(pub, signature, hashlib.new(hname, data).digest(), hname)
    except Exception as e:  # noqa: BLE001
        r.result, r.reason = "permerror", f"chiave non valida: {e}"
        return r
    if ok and r.body_ok:
        r.result = "pass"
    elif ok:
        r.result, r.reason = "fail", "corpo modificato dopo la firma (hash del corpo diverso)"
    else:
        r.result = "fail"
        r.reason = "firma non valida (header modificati o firma falsa)" + ("" if r.body_ok else "; anche il corpo è diverso")
    if r.result == "pass" and hname == "sha1":
        r.reason = "rsa-sha1 (algoritmo debole)"
    if r.result == "pass" and r.key_bits and r.key_bits < 1024:
        r.reason = f"chiave corta ({r.key_bits} bit)"
    if r.expires and tags.get("x", "").isdigit() and int(tags["x"]) < (at or time.time()):
        r.reason = (r.reason + "; " if r.reason else "") + "firma scaduta (x=)"
    return r


# ====================================================================== ARC
@dataclass
class ArcResult:
    instances: int = 0
    chain: str = "none"             # pass / fail / none (cv dell'ultima istanza + verifiche)
    sets: list[dict] = field(default_factory=list)
    reason: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def verify_arc(headers: list[RawHeader], body: bytes, resolver: Resolver) -> ArcResult:
    res = ArcResult()
    by_inst: dict[int, dict[str, RawHeader]] = {}
    for h in headers:
        ln = h.name.lower()
        if ln in ("arc-seal", "arc-message-signature", "arc-authentication-results"):
            m = re.search(r"\bi\s*=\s*(\d+)", header_value(h))
            if m:
                by_inst.setdefault(int(m.group(1)), {})[ln] = h
    if not by_inst:
        return res
    res.instances = max(by_inst)
    ok_chain = True
    for i in range(1, res.instances + 1):
        s = by_inst.get(i, {})
        entry = {"i": i, "seal": "", "cv": "", "ams": "", "aar": "", "domain": "", "selector": ""}
        if len(s) != 3:
            entry["seal"] = "permerror"
            ok_chain = False
            res.reason = f"istanza {i} incompleta"
            res.sets.append(entry)
            continue
        entry["aar"] = header_value(s["arc-authentication-results"])[:400]
        seal_tags = parse_tags(header_value(s["arc-seal"]))
        entry["cv"] = seal_tags.get("cv", "")
        entry["domain"] = seal_tags.get("d", "")
        entry["selector"] = seal_tags.get("s", "")
        ams = verify_dkim(headers, body, s["arc-message-signature"], resolver, "ARC-Message-Signature")
        entry["ams"] = ams.result + (f" ({ams.reason})" if ams.reason else "")
        # dettagli strutturati per l'analisi passaggio per passaggio (deep/authchain)
        entry["ams_result"], entry["ams_reason"], entry["ams_body_ok"] = ams.result, ams.reason, ams.body_ok
        entry["ams_domain"], entry["ams_headers"] = ams.domain, ams.headers
        entry["t"] = seal_tags.get("t", "")
        # ARC-Seal: AAR, AMS, AS di tutte le istanze fino a i, in ordine; la AS corrente senza b=
        data = b""
        for j in range(1, i + 1):
            sj = by_inst.get(j, {})
            for nm in ("arc-authentication-results", "arc-message-signature", "arc-seal"):
                h = sj.get(nm)
                if h is None:
                    continue
                if j == i and nm == "arc-seal":
                    data += canon_header(RawHeader(h.name, _strip_b(h.raw)), "relaxed").rstrip(b"\r\n")
                else:
                    data += canon_header(h, "relaxed")
        key, _rec, err = _fetch_key(resolver, entry["selector"], entry["domain"])
        if key is None or not key.get("p"):
            entry["seal"] = err.split(":")[0] if err else "permerror"
        else:
            try:
                algo = seal_tags.get("a", "rsa-sha256").lower()
                sig = base64.b64decode(seal_tags.get("b", "") + "===")
                pub = base64.b64decode(key["p"] + "===")
                if algo.startswith("ed25519"):
                    ok = ed25519_verify(pub, sig, hashlib.sha256(data).digest())
                else:
                    ok, _bits = rsa_verify(pub, sig, hashlib.sha256(data).digest(), "sha256")
                entry["seal"] = "pass" if ok else "fail"
            except ImportError:
                entry["seal"] = "neutral"
            except Exception:  # noqa: BLE001
                entry["seal"] = "permerror"
        if entry["seal"] != "pass" or (i == 1 and entry["cv"] != "none") or (i > 1 and entry["cv"] != "pass"):
            if entry["seal"] not in ("temperror", "neutral"):
                ok_chain = False
        res.sets.append(entry)
    last = res.sets[-1] if res.sets else {}
    if not ok_chain:
        res.chain = "fail"
    elif last.get("seal") in ("temperror", "neutral"):
        res.chain = "temperror"
    else:
        res.chain = "pass"
    return res


# ====================================================================== SPF
@dataclass
class SpfResult:
    domain: str = ""
    ip: str = ""
    helo: str = ""
    sender: str = ""
    result: str = "none"            # pass fail softfail neutral none permerror temperror
    record: str = ""
    mechanism: str = ""             # il meccanismo che ha deciso
    lookups: int = 0
    trace: list[str] = field(default_factory=list)
    reason: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class _SpfPerm(Exception):
    pass


class _SpfTemp(Exception):
    pass


QUAL = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}


class SpfChecker:
    MAX_LOOKUPS = 10
    MAX_VOID = 2

    def __init__(self, resolver: Resolver):
        self.r = resolver
        self.lookups = 0
        self.void = 0
        self.trace: list[str] = []

    def _count(self) -> None:
        self.lookups += 1
        if self.lookups > self.MAX_LOOKUPS:
            raise _SpfPerm("più di 10 lookup DNS (RFC 7208 §4.6.4)")

    def _q(self, name: str, rtype: str) -> list[str]:
        try:
            ans = self.r.query(name, rtype)
        except DnsError as e:
            raise _SpfTemp(f"DNS {name} {rtype}: {e}") from e
        if not ans:
            self.void += 1
            if self.void > self.MAX_VOID:
                raise _SpfPerm("troppi lookup senza risposta (void lookup)")
        return ans

    def check(self, ip: str, domain: str, sender: str, helo: str = "") -> SpfResult:
        res = SpfResult(domain=domain, ip=ip, helo=helo, sender=sender)
        if not domain:
            res.result, res.reason = "none", "nessun dominio da controllare"
            return res
        try:
            res.result, res.mechanism, res.record = self._check_host(ip, domain, sender, helo, 0)
        except _SpfPerm as e:
            res.result, res.reason = "permerror", str(e)
        except _SpfTemp as e:
            res.result, res.reason = "temperror", str(e)
        res.lookups, res.trace = self.lookups, self.trace
        if not res.record and res.result in ("none",):
            res.reason = res.reason or f"{domain} non pubblica un record SPF"
        return res

    def _record(self, domain: str) -> str:
        try:
            txts = self.r.query(domain, "TXT")
        except DnsError as e:
            raise _SpfTemp(f"DNS {domain} TXT: {e}") from e
        recs = [t for t in txts if re.match(r"^v=spf1(\s|$)", t.strip(), re.I)]
        if len(recs) > 1:
            raise _SpfPerm(f"{domain} ha più di un record SPF")
        return recs[0].strip() if recs else ""

    def _check_host(self, ip: str, domain: str, sender: str, helo: str, depth: int) -> tuple[str, str, str]:
        if depth > 10:
            raise _SpfPerm("include/redirect troppo annidati")
        rec = self._record(domain)
        pad = "  " * depth
        if not rec:
            self.trace.append(f"{pad}{domain}: nessun record SPF")
            return "none", "", ""
        self.trace.append(f"{pad}{domain}: {rec}")
        terms = rec.split()[1:]
        redirect = None
        for term in terms:
            if "=" in term and not re.match(r"^[+\-~?]?(include|a|mx|ptr|ip4|ip6|exists|all)[:/]", term, re.I) \
                    and ":" not in term.split("=")[0]:
                k, v = term.split("=", 1)
                if k.lower() == "redirect":
                    redirect = v
                continue
            q = "+"
            if term[0] in QUAL:
                q, term = term[0], term[1:]
            mech, _sep, arg = term.partition(":")
            cidr4, cidr6 = 32, 128
            m = re.match(r"^([a-z0-9]+)(?:/(\d+))?(?://(\d+))?$", mech, re.I)
            if m and m.group(1).lower() in ("a", "mx"):
                mech = m.group(1)
                cidr4 = int(m.group(2)) if m.group(2) else 32
                cidr6 = int(m.group(3)) if m.group(3) else 128
            if arg:
                mm = re.match(r"^(.*?)(?:/(\d+))?(?://(\d+))?$", arg)
                if mm and mech.lower() in ("a", "mx"):
                    arg = mm.group(1)
                    cidr4 = int(mm.group(2)) if mm.group(2) else cidr4
                    cidr6 = int(mm.group(3)) if mm.group(3) else cidr6
            mech = mech.lower()
            target = self._expand(arg, ip, domain, sender, helo) if arg else domain
            hit = False
            if mech == "all":
                hit = True
            elif mech == "ip4" or mech == "ip6":
                try:
                    hit = ipaddress.ip_address(ip) in ipaddress.ip_network(arg, strict=False)
                except ValueError:
                    if mech == "ip4" and not re.match(r"^[\d./]+$", arg):
                        raise _SpfPerm(f"ip4 non valido: {arg}")
                    hit = False
            elif mech == "a":
                self._count()
                hit = self._match_host(ip, target, cidr4, cidr6)
            elif mech == "mx":
                self._count()
                mxs = self._q(target, "MX")
                if len(mxs) > 10:
                    raise _SpfPerm("più di 10 MX")
                for mx in mxs:
                    host = mx.split(" ", 1)[-1]
                    if self._match_host(ip, host, cidr4, cidr6, count=False):
                        hit = True
                        break
            elif mech == "ptr":
                self._count()
                hit = self._match_ptr(ip, target)
            elif mech == "exists":
                self._count()
                hit = bool(self._q(target, "A"))
            elif mech == "include":
                self._count()
                sub, _m, _r = self._check_host(ip, target, sender, helo, depth + 1)
                if sub == "pass":
                    hit = True
                elif sub in ("temperror",):
                    raise _SpfTemp(f"include:{target} temperror")
                elif sub in ("permerror", "none"):
                    raise _SpfPerm(f"include:{target} → {sub}")
            else:
                raise _SpfPerm(f"meccanismo sconosciuto: {mech}")
            if hit:
                self.trace.append(f"{pad}  → {q if q != '+' else ''}{term} corrisponde: {QUAL[q]}")
                return QUAL[q], f"{q if q != '+' else ''}{term}", rec
        if redirect:
            self._count()
            target = self._expand(redirect, ip, domain, sender, helo)
            self.trace.append(f"{pad}  redirect={target}")
            r, m, _rec = self._check_host(ip, target, sender, helo, depth + 1)
            if r == "none":
                raise _SpfPerm(f"redirect a {target} senza record")
            return r, m, rec
        self.trace.append(f"{pad}  nessun meccanismo corrisponde: neutral")
        return "neutral", "(default)", rec

    def _match_host(self, ip: str, host: str, c4: int, c6: int, count: bool = True) -> bool:
        a = ipaddress.ip_address(ip)
        rtype = "A" if a.version == 4 else "AAAA"
        for x in self._q(host, rtype):
            try:
                if a in ipaddress.ip_network(f"{x}/{c4 if a.version == 4 else c6}", strict=False):
                    return True
            except ValueError:
                continue
        return False

    def _match_ptr(self, ip: str, target: str) -> bool:
        try:
            names = self._q(reverse_name(ip), "PTR")[:10]
        except ValueError:
            return False
        for n in names:
            n = n.rstrip(".").lower()
            if n == target.lower() or n.endswith("." + target.lower()):
                if ip in self.r.ips(n):
                    return True
        return False

    def _expand(self, s: str, ip: str, domain: str, sender: str, helo: str) -> str:
        local, _at, sdom = (sender or f"postmaster@{domain}").rpartition("@")
        local = local or "postmaster"
        a = ipaddress.ip_address(ip)
        if a.version == 4:
            i_val = ip
        else:
            i_val = ".".join(a.exploded.replace(":", ""))
        vals = {"s": sender or f"postmaster@{domain}", "l": local, "o": sdom or domain, "d": domain, "i": i_val,
                "p": "unknown", "v": "in-addr" if a.version == 4 else "ip6", "h": helo or domain,
                "c": ip, "r": "unknown", "t": str(int(time.time()))}

        def rep(m: re.Match) -> str:
            letter, digits, rev, delim = m.group(1).lower(), m.group(2), m.group(3), m.group(4) or "."
            v = vals.get(letter, "")
            parts = re.split("[" + re.escape(delim) + "]", v)
            if rev:
                parts.reverse()
            if digits:
                parts = parts[-int(digits):]
            return ".".join(parts)

        s = s.replace("%%", "\x00").replace("%_", " ").replace("%-", "%20")
        s = re.sub(r"%\{([a-zA-Z])(\d*)(r?)([.\-+,/_=]*)\}", rep, s)
        return s.replace("\x00", "%")


# ====================================================================== DMARC
@dataclass
class DmarcResult:
    domain: str = ""                # dominio del From
    record_domain: str = ""         # dove è stato trovato il record (_dmarc.<dominio> o organizzativo)
    record: str = ""
    policy: str = ""                # none / quarantine / reject
    sp: str = ""
    pct: int = 100
    adkim: str = "r"
    aspf: str = "r"
    rua: str = ""
    spf_aligned: bool = False
    dkim_aligned: bool = False
    result: str = "none"            # pass / fail / none / temperror / permerror
    disposition: str = ""           # cosa dovrebbe fare il destinatario
    reason: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def check_dmarc(from_domain: str, spf: SpfResult, spf_domain: str, dkims: list[DkimResult],
                resolver: Resolver) -> DmarcResult:
    r = DmarcResult(domain=from_domain)
    if not from_domain:
        r.result, r.reason = "permerror", "header From senza dominio"
        return r
    org = org_domain(from_domain)
    rec = ""
    try:
        for d in dict.fromkeys((from_domain, org)):
            recs = [t for t in resolver.query("_dmarc." + d, "TXT") if t.strip().lower().startswith("v=dmarc1")]
            if recs:
                rec, r.record_domain = recs[0], "_dmarc." + d
                break
    except DnsError as e:
        r.result, r.reason = "temperror", f"DNS: {e}"
        return r
    tags = parse_tags(rec) if rec else {}
    r.record = rec
    r.policy = tags.get("p", "").lower()
    r.sp = tags.get("sp", "").lower()
    r.adkim = tags.get("adkim", "r").lower()
    r.aspf = tags.get("aspf", "r").lower()
    r.rua = tags.get("rua", "")
    try:
        r.pct = int(tags.get("pct", "100"))
    except ValueError:
        r.pct = 100
    r.spf_aligned = spf.result == "pass" and aligned(spf_domain, from_domain, r.aspf == "s")
    r.dkim_aligned = any(d.result == "pass" and aligned(d.domain, from_domain, r.adkim == "s") for d in dkims)
    passed = r.spf_aligned or r.dkim_aligned
    if not rec:
        r.result = "none"
        r.reason = f"{from_domain} non pubblica un record DMARC: chiunque può spedire a suo nome senza conseguenze"
        if passed:
            r.reason = "nessun record DMARC (ma SPF o DKIM allineati)"
        return r
    r.result = "pass" if passed else "fail"
    pol = r.sp if (r.sp and from_domain != org and r.record_domain == "_dmarc." + org) else r.policy
    if r.result == "fail":
        r.disposition = {"reject": "rifiutare", "quarantine": "mettere in spam/quarantena"}.get(pol, "nessuna azione (p=none)")
        why = []
        if spf.result == "pass" and not r.spf_aligned:
            why.append(f"SPF pass ma per {spf_domain}, non allineato a {from_domain}")
        elif spf.result != "pass":
            why.append(f"SPF {spf.result}")
        ok_dkim = [d for d in dkims if d.result == "pass"]
        if ok_dkim and not r.dkim_aligned:
            why.append("DKIM valido ma per " + ", ".join(sorted({d.domain for d in ok_dkim})) + ", non allineato")
        elif not ok_dkim:
            why.append("nessuna firma DKIM valida")
        r.reason = "; ".join(why)
    return r


# ====================================================================== Authentication-Results
@dataclass
class AuthResultsEntry:
    authserv: str
    method: str
    result: str
    props: dict
    comment: str
    header: str = "Authentication-Results"

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def parse_auth_results(value: str, header: str = "Authentication-Results") -> list[AuthResultsEntry]:
    v = re.sub(r"\s+", " ", value).strip()
    # i commenti tra parentesi contengono spesso ';': li si protegge prima di dividere
    comments: list[str] = []

    def keep(m):
        comments.append(m.group(0)[1:-1])
        return f"\x00{len(comments) - 1}\x00"

    prev = None
    while prev != v:
        prev = v
        v = re.sub(r"\([^()]*\)", keep, v)
    parts = [p.strip() for p in v.split(";")]
    authserv = re.sub(r"\x00\d+\x00", "", parts[0]).strip() if parts else ""
    out = []
    for p in parts[1:]:
        m = re.match(r"^([\w.-]+)\s*=\s*([\w.-]+)(.*)$", p)
        if not m:
            continue
        rest = m.group(3)
        com = " ".join(_restore(c, comments) for c in re.findall(r"\x00(\d+)\x00", rest))
        rest = re.sub(r"\x00\d+\x00", " ", rest)
        props = dict(re.findall(r"([\w.-]+)\s*=\s*(\"[^\"]*\"|\S+)", rest))
        props = {k: val.strip('"') for k, val in props.items()}
        out.append(AuthResultsEntry(authserv, m.group(1).lower(), m.group(2).lower(), props, com, header))
    return out


def _restore(idx: str, comments: list[str]) -> str:
    s = comments[int(idx)]
    while re.search(r"\x00(\d+)\x00", s):
        s = re.sub(r"\x00(\d+)\x00", lambda m: "(" + comments[int(m.group(1))] + ")", s)
    return s


def parse_received_spf(value: str) -> dict:
    v = re.sub(r"\s+", " ", value).strip()
    m = re.match(r"^(\w+)", v)
    out = {"result": m.group(1).lower() if m else ""}
    for k, val in re.findall(r"([\w-]+)=(\"[^\"]*\"|[^;\s]+)", v):
        out[k.lower()] = val.strip('"')
    c = re.search(r"\((.*?)\)", v)
    out["comment"] = c.group(1) if c else ""
    return out


def sender_domain(return_path: str, helo: str) -> tuple[str, str]:
    """(dominio per SPF, indirizzo) dalla busta: Return-Path, altrimenti HELO (bounce <>)."""
    addr = (return_path or "").strip().strip("<>").strip()
    d = domain_of(addr)
    if d:
        return d, addr
    h = (helo or "").strip("[]").lower()
    return (h if "." in h and not re.fullmatch(r"[\d.]+", h) else ""), f"postmaster@{h}" if h else ""
