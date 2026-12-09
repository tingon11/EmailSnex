# EmailSnex

*English · [Italiano](README.it.md)*

Forensic analysis of an email, with the same look as PCSnex and DroidSnex (AndrOsint style).
EmailSnex is used to **assess the risk of an email**: open the message file and EmailSnex rebuilds
the route between the servers, really checks SPF / DKIM / DMARC / ARC against DNS, looks for signs
of forgery and phishing, shows the route on a **map** and a **graph** and, if you want, queries
free external services (VirusTotal, AbuseIPDB, abuse.ch…).

The file is never modified and nothing is opened or run: links and attachments are only analysed.

## Getting started

```
pip install -r requirements.txt
python gui.py                      # user interface
python gui.py email.eml            # opens a file straight away
python run.py email.eml --html     # command line, with an HTML report in captures/
python run.py email.eml --pdf      # PDF report (A4, printed by Edge or Chrome)
python run.py email.eml --stix --misp        # indicators (IOC) as STIX 2.1 and as a MISP event
python run.py a.eml b.eml c.eml --compare    # comparison: shared campaigns and infrastructure
```

Python 3.10 or newer is required. Only `customtkinter` and `pillow` are essential; the other
packages in `requirements.txt` are optional but recommended.

## Formats

| Format | Notes |
|---|---|
| `.eml` | standard MIME message (Thunderbird, Outlook "Save as", Gmail "Download message") |
| `.msg` | Outlook; complete with `extract-msg`, reduced with `olefile` |
| `.emlx` | Apple Mail |
| `.mbox` / `.mbx` | several messages: you choose which one to analyse |
| `.zip` | archive containing one of the formats above |
| `.txt` / pasted text | headers only (Gmail: ⋮ → Show original; Outlook: File → Properties) |

## What it analyses

- **Route**: every `Received` header (who passed the message to whom, when, HELO, reverse DNS,
  protocol, TLS, delays), plus `X-Originating-IP` and the other origin headers.
- **IPs**: city and ASN (DB-IP Lite), cloud ranges, Tor nodes, PTR, reputation lists.
- **Verified authentication**: SPF evaluated according to RFC 7208 (include, redirect, macros,
  10-lookup limit), DKIM signatures checked cryptographically (RSA and Ed25519, simple/relaxed
  canonicalization), DMARC with alignment and organizational domain, ARC chain. Next to them are
  the verdicts written by the servers (`Authentication-Results`, `Received-SPF`).
- **Signs of forgery**: look-alike domains (paypa1, pay-pal-secure, IDN/punycode), display name
  with a different address, different Reply-To and Return-Path, inconsistent dates, domain
  without MX, suspicious Message-ID and sending program, recently registered domain (RDAP).
- **Links**: visible text different from the destination, shortened URLs, IP instead of a
  domain, `@` in the URL, domains in malware lists.
- **Attachments**: MD5 / SHA-1 / SHA-256, real type from the first bytes, double extensions,
  executables, macros in Office documents, archive contents.
- **Hash of the email file**: MD5, SHA-1 and SHA-256 of the original file as it is on disk, in
  the summary, in the reports and in the IOC exports, as a chain of custody.
- **Danger level** from 0 to 5, with the same colours as PCSnex.

### Deep analysis ("In depth" tab and report section)

- **Attachments in depth**: real type against extension, VBA/XLM macros with auto-run and
  suspicious commands (`oletools`), remote templates, DDE, Equation Editor, PDFs with JavaScript
  (even obfuscated or compressed), nested or encrypted archives (ZIP, RAR, 7z, ISO, TAR…) with the
  password looked up in the email text, LNK shortcuts, HTML smuggling, QR codes in images
  (`zxing-cpp`). The inner hashes become indicators for VirusTotal / MalwareBazaar.
- **DKIM and ARC verified step by step**: headers added after the signature, `l=` with unsigned
  text, old signatures (replay), ARC chain with seal, message signature and what every
  forwarding server had seen.
- **Timeline**: time jumps between hops, dates in the future or impossible, wrong day of the
  week, inconsistent time zones.
- **Domain age and certificates**: RDAP with WHOIS fallback and first HTTPS certificate from
  crt.sh (only with "Query services").
- **Impersonation**: homoglyphs and mixed scripts, punycode, typosquatting (swapped letters,
  adjacent keys, bitsquatting, other TLD), well-known brands and your own domains (Config →
  Domains to protect, plus those of the recipients), display name imitating a colleague or a role.
- **Links**: redirects read without opening the link (SafeLinks, Proofpoint, Google…), shorteners
  resolved without visiting the final page, URLs in QR codes and in attached PDF / HTML files.
- **HTML body**: forms asking for credentials, hidden text and links, invisible characters,
  tracking pixels, scripts, meta refresh, text part different from the HTML part.
- **Networks**: cloud / VPS, VPN, Tor, networks in Spamhaus ASN-DROP or bulletproof hosting,
  servers that claim to be a provider but use someone else's network.
- **Mail client fingerprint**: X-Mailer, User-Agent, Message-ID format and header order
  compared with the declared program.
- **Comparing emails** ("Compare emails…" button or `--compare`): shared elements and groups of
  the same campaign, with an HTML report. **IOC export** as STIX 2.1 and MISP.

## Map and graph

They are the same modules as PCSnex: the Natural Earth vector map shows every server on the route
with the numbered path line; the graph puts the email in the centre, the servers in a chain with
the delays, the sender's domains, the link hosts with their IPs and the attachments. Both can be
detached into a separate window (⧉).

## External services (optional)

The keys are entered in the **Config** tab and stay in `config.json` (do not share it; it is
excluded by `.gitignore`). Only the indicators are sent, never the text of the email.

| Service | Key | What it checks |
|---|---|---|
| VirusTotal | free (4 requests/minute) | IPs, domains, URLs, hashes |
| AbuseIPDB | free | reports about IPs |
| abuse.ch (URLhaus, MalwareBazaar, ThreatFox) | free | malware URLs, hashes and IOCs |
| Google Safe Browsing | free | phishing and malware in URLs |
| urlscan.io | optional | public scans of the domains |
| AlienVault OTX | optional | threat intelligence pulses |
| Shodan | free | ports and services of the IPs |
| ipinfo.io | free | location and ASN |
| RDAP, DNSBL (Spamhaus, SpamCop, Barracuda, SURBL…) | none | domain age, blacklists |

Some free services and data sets are for non-commercial use only: see `THIRD_PARTY_NOTICES.md`.

## Local data

The DB-IP databases, the city-level map, the reputation lists and the Public Suffix List are
downloaded from the **Config** tab into the `data/` folder of EmailSnex. EmailSnex only uses its
own data, its own configuration (`config.json`) and its own API keys: it reads nothing from
PCSnex, DroidSnex or other programs.

## Manual

The illustrated manual, with numbered screenshots, is in `docs/manual/<language>/MANUAL.md` in 9
languages (English, Italian, German, French, Spanish, Dutch, Polish, Greek, Albanian) and opens
from the **Manual** button in the program. `python tools/make_manual.py` regenerates the
screenshots.

## Logo and Windows build

With the Panchang font installed, `python tools/make_logo.py` regenerates the logo and the icon
in the AndrOsint style. `python tools/build_exe.py` creates `dist/EmailSnex/` with PyInstaller.

## License

EmailSnex is © 2026 Andrea Cumini - andrea@osintinfo.net - www.osintinfo.net and is free software
under the **GNU General Public License v3 or later** (`LICENSE`), with these additional terms
(section 7 of the GPLv3, full text in `NOTICE`):

- whoever redistributes the program, modified or not, must **keep the author's name and the
  copyright notices** in the source files, in the "Information and licenses" window, in `NOTICE` and in
  the README;
- modified versions must be marked as such and must not be presented as the original.

Third-party components, data and services, with their licenses, are listed in
`THIRD_PARTY_NOTICES.md`.
