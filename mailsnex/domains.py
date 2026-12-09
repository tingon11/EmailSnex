# EmailSnex — domini: dominio organizzativo, allineamento, somiglianze.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Dominio organizzativo (per l'allineamento DMARC) e confronti fra domini.

Il dominio organizzativo è "il nome registrato": mail.esempio.co.uk -> esempio.co.uk. Il modo
corretto usa la Public Suffix List (publicsuffix.org): se è stata scaricata da Config
(data/public_suffix_list.dat) si usa quella, altrimenti una lista ridotta dei suffissi più comuni.
"""
from __future__ import annotations

import os
import re
import unicodedata

PSL_FILE = "public_suffix_list.dat"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
# suffissi a più livelli frequenti (ridotta: va bene per la maggior parte dei casi)
_BUILTIN = """
co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk police.uk
com.au net.au org.au edu.au gov.au asn.au id.au co.nz org.nz net.nz govt.nz ac.nz
co.jp ne.jp or.jp ac.jp go.jp com.br net.br org.br gov.br com.ar com.mx org.mx gob.mx com.co com.pe com.ve
com.cn net.cn org.cn gov.cn edu.cn com.hk org.hk com.tw org.tw co.kr or.kr go.kr com.sg com.my com.ph com.vn
co.in net.in org.in gov.in ac.in co.id or.id go.id co.th in.th ac.th co.za org.za gov.za co.il org.il ac.il
com.tr org.tr gov.tr com.ua net.ua org.ua com.ru net.ru org.ru com.pl net.pl org.pl com.gr gov.gr
com.es org.es gob.es com.pt gov.pt co.at or.at gv.at com.eg com.sa com.ng com.pk co.ke
gov.it edu.it co.it pec.it
blogspot.com github.io gitlab.io herokuapp.com appspot.com azurewebsites.net cloudfront.net pages.dev
netlify.app vercel.app web.app firebaseapp.com workers.dev onmicrosoft.com sharepoint.com myshopify.com
wixsite.com weebly.com ngrok.io ngrok-free.app duckdns.org no-ip.org ddns.net
"""
_psl: tuple[set, set, set] | None = None


def load_psl(data_dir: str | None) -> bool:
    """Carica la Public Suffix List se è in data_dir; ritorna True se c'è."""
    global _psl
    path = os.path.join(data_dir or "", PSL_FILE)
    if not data_dir or not os.path.isfile(path):
        return False
    rules, wild, exc = set(), set(), set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            line = line.split()[0].lower()
            try:
                line = line.encode("idna").decode("ascii") if not line.isascii() else line
            except UnicodeError:
                pass
            if line.startswith("!"):
                exc.add(line[1:])
            elif line.startswith("*."):
                wild.add(line[2:])
            else:
                rules.add(line)
    _psl = (rules, wild, exc)
    return True


def psl_loaded() -> bool:
    return _psl is not None


def org_domain(domain: str) -> str:
    d = (domain or "").strip().strip(".").lower()
    if not d or _looks_ip(d):
        return d
    labels = d.split(".")
    if _psl is not None:
        rules, wild, exc = _psl
        best = 1                                        # regola implicita "*"
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            n = len(labels) - i
            if cand in exc:
                best = max(best, n - 1)
                continue
            if cand in rules:
                best = max(best, n)
            parent = ".".join(labels[i + 1:])
            if parent and parent in wild:
                best = max(best, n)
        suffix_len = best
    else:
        suffix_len = 1
        for n in (3, 2):
            if len(labels) > n and ".".join(labels[-n:]) in _builtin():
                suffix_len = n
                break
    if len(labels) <= suffix_len:
        return d
    return ".".join(labels[-(suffix_len + 1):])


_bset: set | None = None


def _builtin() -> set:
    global _bset
    if _bset is None:
        _bset = set(_BUILTIN.split())
    return _bset


def _looks_ip(s: str) -> bool:
    return bool(re.fullmatch(r"[\d.]+", s)) or ":" in s


def aligned(a: str, b: str, strict: bool = False) -> bool:
    a, b = (a or "").lower().strip("."), (b or "").lower().strip(".")
    if not a or not b:
        return False
    return a == b if strict else org_domain(a) == org_domain(b)


def domain_of(addr: str) -> str:
    addr = (addr or "").strip().strip("<>").rstrip(".")
    return addr.rsplit("@", 1)[1].lower().rstrip(">") if "@" in addr else ""


# ------------------------------------------------------------------ somiglianze (domini civetta)
CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
                            "$": "s", "@": "a", "|": "l", "!": "i"})
MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"), ("ii", "u"))
# marchi spesso imitati nelle email di phishing (dominio organizzativo)
BRANDS = (
    "paypal.com", "apple.com", "icloud.com", "microsoft.com", "office.com", "outlook.com", "live.com", "office365.com",
    "google.com", "gmail.com", "amazon.com", "amazon.it", "netflix.com", "facebook.com", "instagram.com",
    "whatsapp.com", "linkedin.com", "dropbox.com", "docusign.com", "docusign.net", "adobe.com", "dhl.com", "ups.com",
    "fedex.com", "poste.it", "posteitaliane.it", "intesasanpaolo.com", "unicredit.it", "bancobpm.it", "bnl.it",
    "mps.it", "credem.it", "bper.it", "ing.it", "fineco.it", "mediolanum.it", "nexi.it", "satispay.com",
    "agenziaentrate.gov.it", "inps.it", "aruba.it", "register.it", "tim.it", "vodafone.it", "windtre.it", "iliad.it",
    "enel.it", "eni.com", "bartolini.it", "brt.it", "gls-italy.com", "sda.it", "ebay.com", "ebay.it", "zalando.it",
    "booking.com", "airbnb.com", "binance.com", "coinbase.com", "revolut.com", "n26.com", "wise.com", "visa.com",
    "mastercard.com", "americanexpress.com", "chase.com", "wellsfargo.com", "bankofamerica.com", "hsbc.com",
    "steamcommunity.com", "telegram.org", "spid.gov.it", "pagopa.gov.it", "ups.it", "dhl.it", "yahoo.com",
)


# domini legittimi dei marchi che "contengono il marchio" ma non sono imitazioni (servizi di invio, CDN, login)
BRAND_OWNED = frozenset("""
amazonses.com amazonaws.com awstrack.me amazonpay.com amazon-adsystem.com googlemail.com googleusercontent.com
googleapis.com googlevideo.com google-analytics.com googletagmanager.com googlesyndication.com googleadservices.com
microsoftonline.com microsoftstore.com microsoft365.com office365.com office.net onmicrosoft.com outlook.office.com
paypal-communication.com paypal-community.com paypalobjects.com paypal-corp.com icloud-content.com apple-cloudkit.com
facebookmail.com instagrammail.com whatsapp.net linkedinmobileapp.com dropboxusercontent.com dropboxmail.com
docusign.net adobesign.com adobelogin.com adobecc.com ebaystatic.com ebayimg.com ebay-kleinanzeigen.de netflixmail.com
booking-mail.com bookingmail.com airbnbmail.com steampowered.com steamstatic.com telegram.me binance.info revolut.me
""".split())

# marchi che si riconoscono dal nome (nel nome del mittente, nei loghi) ma il cui dominio ha un nome diverso:
# nome -> domini che lo possono usare davvero
BRAND_NAMES = {
    "quickbooks": ("intuit.com", "quickbooks.com", "intuit.ca", "intuit.co.uk"), "intuit": ("intuit.com", "intuit.ca", "intuit.co.uk"),
    "turbotax": ("intuit.com", "turbotax.com"), "mailchimp": ("mailchimp.com", "intuit.com", "mcsv.net", "mcdlv.net"),
    "onedrive": ("microsoft.com", "live.com", "outlook.com", "office.com", "sharepoint.com", "onmicrosoft.com"),
    "sharepoint": ("microsoft.com", "sharepoint.com", "office.com", "onmicrosoft.com"),
    "office 365": ("microsoft.com", "office.com", "office365.com", "onmicrosoft.com", "outlook.com"),
    "microsoft 365": ("microsoft.com", "office.com", "office365.com", "onmicrosoft.com", "outlook.com"),
    "wetransfer": ("wetransfer.com", "we.tl"), "metamask": ("metamask.io", "consensys.net", "consensys.io"),
    "trust wallet": ("trustwallet.com",), "ledger live": ("ledger.com",), "norton 360": ("norton.com", "nortonlifelock.com", "gen.digital"),
    "mcafee": ("mcafee.com",), "geek squad": ("bestbuy.com", "geeksquad.com"), "american express": ("americanexpress.com", "aexp.com"),
    "wells fargo": ("wellsfargo.com",), "bank of america": ("bankofamerica.com", "bofa.com"), "usps": ("usps.com", "usps.gov"),
    "royal mail": ("royalmail.com",), "hmrc": ("hmrc.gov.uk", "gov.uk"), "zoom": ("zoom.us", "zoom.com"),
    "spotify": ("spotify.com",), "shopify": ("shopify.com", "myshopify.com"), "godaddy": ("godaddy.com",),
    "namecheap": ("namecheap.com",), "coinbase": ("coinbase.com",), "binance": ("binance.com", "binance.info"),
    "docusign": ("docusign.com", "docusign.net"), "dropbox": ("dropbox.com", "dropboxmail.com"),
    "netflix": ("netflix.com", "netflixmail.com"), "paypal": ("paypal.com", "paypal.it", "paypal-communication.com"),
    "amazon": ("amazon.com", "amazon.it", "amazon.de", "amazon.fr", "amazon.es", "amazon.co.uk", "amazonses.com"),
    "apple": ("apple.com", "icloud.com", "me.com"), "icloud": ("apple.com", "icloud.com", "me.com"),
}


def brand_names_in(text: str) -> list[str]:
    """Marchi (BRAND_NAMES e il nome di BRANDS) citati in un testo, per parola intera."""
    low = " " + re.sub(r"[^a-z0-9]+", " ", (text or "").lower()) + " "
    out = [n for n in BRAND_NAMES if f" {n} " in low]
    for b in BRANDS:
        bn = b.split(".")[0]
        if len(bn) >= 5 and f" {bn} " in low and bn not in out:
            out.append(bn)
    return out


def brand_as_written(name: str, *texts: str) -> str:
    """Il marchio come compare nel testo (QuickBooks invece di quickbooks)."""
    pat = r"[^a-z0-9]+".join(re.escape(w) for w in name.split())
    for t in texts:
        m = re.search(rf"(?i)(?<![a-z0-9]){pat}(?![a-z0-9])", t or "")
        if m:
            return m.group(0)
    return name


def brand_owns(name: str, domain: str) -> bool:
    """Il dominio appartiene davvero al marchio `name`?"""
    o = org_domain(domain or "")
    if not o:
        return False
    owners = set(BRAND_NAMES.get(name, ())) | {b for b in BRANDS if b.split(".")[0] == name}
    return o in owners or o.split(".")[0] == name.replace(" ", "") or o in BRAND_OWNED and o.startswith(name[:4])


def skeleton(name: str) -> str:
    """Forma "a scheletro" di un nome per confrontare caratteri simili (0/o, rn/m, accenti, cirillico)."""
    s = unicodedata.normalize("NFKD", name.lower())
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.translate(str.maketrans("аеорсухіјѕԁɡӏոһԛԝⅼ", "aeopcyxijsdglnhqwl"))   # cirillico/latini simili
    s = s.translate(CONFUSABLE)
    for a, b in MULTI:
        s = s.replace(a, b)
    return s.replace("-", "").replace("_", "")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def decode_idna(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna") if "xn--" in domain.lower() else domain
    except UnicodeError:
        return domain


def lookalike(domain: str, extra: tuple[str, ...] = ()) -> tuple[str, str] | None:
    """(marchio imitato, motivo) se il dominio assomiglia a uno noto senza esserlo."""
    d = org_domain(decode_idna(domain.lower()))
    if not d or d in BRAND_OWNED:
        return None
    name = d.split(".")[0]
    for brand in tuple(extra) + BRANDS:
        b = org_domain(brand)
        if d == b:
            return None
    for brand in tuple(extra) + BRANDS:
        b = org_domain(brand)
        bname = b.split(".")[0]
        if len(bname) < 4:
            continue
        if not d.isascii() and skeleton(d) == skeleton(b):
            return b, "caratteri internazionali che imitano " + b
        if skeleton(name) == skeleton(bname) and name != bname:
            return b, "caratteri sostituiti (" + name + " ~ " + bname + ")"
        if name == bname and d != b:
            return b, "stesso nome con un'altra estensione (." + d.split(".", 1)[1] + ")"
        if len(name) >= 5 and levenshtein(name, bname) == 1:
            return b, "differisce di una lettera da " + bname
        sk, sb = skeleton(name), skeleton(bname)
        if sb in sk and sk != sb and len(bname) >= 5 and ("-" in name or sk.startswith(sb) or sk.endswith(sb)):
            return b, "contiene il marchio " + bname
    return None
