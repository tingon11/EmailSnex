# Third-party components, data and services

EmailSnex is © 2026 Andrea Cumini and is licensed under **GPL-3.0-or-later** with the
additional attribution terms of section 7 described in [`NOTICE`](NOTICE)
(full license text in [`LICENSE`](LICENSE)).

This file lists every third-party component, data set and online service that EmailSnex uses,
with its license, and whether it is compatible with the GPLv3.
Unless stated otherwise, databases, lists and services are **downloaded or queried by the user at
runtime** and are **not** redistributed with EmailSnex.

*Licenses checked on 9 December 2026 against the package metadata on PyPI. Check them again
before a public release, because projects can change license between versions.*

## Python libraries

The libraries are not included in the source repository: `pip install -r requirements.txt`
installs them. The Windows build made with PyInstaller (`tools/build_exe.py`) **does** include
them, so whoever distributes that build must also distribute these notices and the license
texts of the libraries.

| Package | License | Required? | Used for | GPLv3 |
|---|---|---|---|---|
| [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) | MIT ¹ | yes | user interface | ✅ |
| [darkdetect](https://github.com/albertosottile/darkdetect) | BSD-3-Clause | yes (with CustomTkinter) | system theme | ✅ |
| [packaging](https://github.com/pypa/packaging) | Apache-2.0 OR BSD-2-Clause | yes (with CustomTkinter) | version checks | ✅ |
| [Pillow](https://python-pillow.org) | MIT-CMU (HPND) | yes | images, map | ✅ |
| [dnspython](https://www.dnspython.org) | ISC | optional | DNS through the system resolver | ✅ |
| [extract-msg](https://github.com/TeamMsgExtractor/msg-extractor) | GPL-3.0 | optional | Outlook `.msg` files | ✅ (same license family) |
| ↳ [compressed-rtf](https://github.com/delimitry/compressed_rtf) | MIT | with extract-msg | | ✅ |
| ↳ [RTFDE](https://github.com/seamustuohy/RTFDE) | LGPL-3.0 | with extract-msg | | ✅ |
| ↳ [lark](https://github.com/lark-parser/lark) | MIT | with RTFDE | | ✅ |
| ↳ [red-black-tree-mod](https://pypi.org/project/red-black-tree-mod/) | MIT | with extract-msg | | ✅ |
| ↳ [tzlocal](https://github.com/regebro/tzlocal) | MIT | with extract-msg | | ✅ |
| ↳ [ebcdic](https://github.com/roskakori/CodecMapper) | BSD-2-Clause | with extract-msg | | ✅ |
| ↳ [beautifulsoup4](https://www.crummy.com/software/BeautifulSoup/) | MIT | with extract-msg | | ✅ |
| [olefile](https://github.com/decalage2/olefile) | BSD-2-Clause | optional | `.msg` and Office documents | ✅ |
| [oletools](https://github.com/decalage2/oletools) | BSD-2-Clause | optional | VBA/XLM macros, DDE, OLE objects | ✅ |
| ↳ [pcodedmp](https://github.com/bontchev/pcodedmp) | GPL-3.0 | with oletools | VBA p-code | ✅ (same license family) |
| ↳ [msoffcrypto-tool](https://github.com/nolze/msoffcrypto-tool) | MIT | with oletools | encrypted Office files | ✅ |
| ↳ [pyparsing](https://github.com/pyparsing/pyparsing) | MIT | with oletools | | ✅ |
| ↳ [easygui](https://github.com/robertlugg/easygui) | BSD-3-Clause | with oletools | | ✅ |
| ↳ [colorclass](https://github.com/Robpol86/colorclass) | MIT | with oletools | | ✅ |
| [cryptography](https://cryptography.io) | Apache-2.0 OR BSD-3-Clause | optional | DKIM Ed25519, fast RSA | ✅ |
| ↳ [cffi](https://cffi.readthedocs.io) / [pycparser](https://github.com/eliben/pycparser) | MIT-0 / BSD-3-Clause | with cryptography | | ✅ |
| [zxing-cpp](https://github.com/zxing-cpp/zxing-cpp) | Apache-2.0 | optional | QR codes in attachments | ✅ (Apache-2.0 is compatible with GPLv3) |
| [opencv-python](https://github.com/opencv/opencv-python) | Apache-2.0 | optional, alternative to zxing-cpp | QR codes | ✅ |
| [pyzbar](https://github.com/NaturalHistoryMuseum/pyzbar) + zbar | MIT + LGPL-2.1 | optional, alternative to zxing-cpp | QR codes | ✅ |
| [NumPy](https://numpy.org) | BSD-3-Clause (and others, all permissive) | with opencv | | ✅ |
| [certifi](https://github.com/certifi/python-certifi) | MPL-2.0 | optional | up-to-date CA certificates | ✅ |

¹ The CustomTkinter repository and its PyPI classifier say MIT; the "License" field of the
6.0.0 package on PyPI says CC0-1.0. Both are compatible with the GPLv3.

Without the optional packages EmailSnex still works: DNS with its own client (UDP/TCP or
DNS-over-HTTPS), RSA verified in pure Python, `.msg` read in a reduced way, no QR codes.

### Runtime and build tools

| Component | License | Notes | GPLv3 |
|---|---|---|---|
| [Python](https://www.python.org) | PSF License | interpreter; included in the Windows build | ✅ |
| [Tcl/Tk](https://www.tcl.tk) (tkinter) | Tcl/Tk license (BSD-style) | included in the Windows build | ✅ |
| [PyInstaller](https://pyinstaller.org) | GPL-2.0-or-later with bootloader exception | build tool only; the exception allows any license for the built program | ✅ |

## Code written from specifications

The SPF (RFC 7208), DKIM (RFC 6376), DMARC (RFC 7489) and ARC (RFC 8617) checks, the DNS client
and the reader of the [MaxMind DB format](https://maxmind.github.io/MaxMind-DB/) are written from
scratch in this repository. No third-party code is copied.

## Data

| Data | License / terms | How it gets in | Attribution |
|---|---|---|---|
| [DB-IP City Lite / ASN Lite](https://db-ip.com/db/lite.php) | CC BY 4.0 | downloaded by the user (Config tab) | **required**: "IP Geolocation by DB-IP", shown on the map, in the About window and in the reports |
| [Natural Earth](https://www.naturalearthdata.com) | public domain | `world.json` and `vector-50m.json.gz` are **included** in `mailsnex/gui/assets`; the 1:10m layer is downloaded from the Config tab | not required, given anyway: "Made with Natural Earth" |
| [Public Suffix List](https://publicsuffix.org) | MPL-2.0 | downloaded by the user | in this file |
| [URLhaus](https://urlhaus.abuse.ch) (abuse.ch), through [urlhaus-filter](https://gitlab.com/malware-filter/urlhaus-filter) | CC0 | downloaded by the user | in this file |
| [StevenBlack hosts](https://github.com/StevenBlack/hosts) | MIT | downloaded by the user | in this file |
| [Tor exit nodes](https://check.torproject.org/torbulkexitlist) (Tor Project) | public list, no license stated | downloaded by the user | in this file |
| IP ranges published by [AWS](https://ip-ranges.amazonaws.com/ip-ranges.json), [Google Cloud](https://www.gstatic.com/ipranges/cloud.json), [Microsoft Azure](https://www.microsoft.com/en-us/download/details.aspx?id=56519), [Cloudflare](https://www.cloudflare.com/ips/), [Oracle Cloud](https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json) | public lists published by each provider | downloaded by the user | in this file |
| [Spamhaus ASN-DROP](https://www.spamhaus.org/drop/) | [Spamhaus DROP terms](https://www.spamhaus.org/drop/terms/) | downloaded by the user | in this file |

None of these data sets is combined with the EmailSnex code in a way that the GPL covers. The
only data included in the repository (Natural Earth) is in the public domain.

## Online services (optional)

They are used only with the "Query services" button (or the automatic option). Only the
indicators are sent (IPs, domains, URLs, attachment hashes), never the text of the email.
EmailSnex only calls their public APIs, so their terms of use do not affect the license of
EmailSnex, but **they bind the user** who queries them.

| Service | Key | Terms to keep in mind |
|---|---|---|
| [VirusTotal](https://www.virustotal.com) | free | the free public API is for non-commercial use and has rate limits |
| [AbuseIPDB](https://www.abuseipdb.com) | free | daily limits |
| [abuse.ch](https://abuse.ch) (URLhaus, MalwareBazaar, ThreatFox) | free (Auth-Key) | [abuse.ch terms of use](https://abuse.ch/terms-of-use/) |
| [Google Safe Browsing](https://developers.google.com/safe-browsing) | free | the free API is for non-commercial use |
| [urlscan.io](https://urlscan.io) | optional | public scans are visible to everyone |
| [AlienVault OTX](https://otx.alienvault.com) | free | |
| [Shodan](https://www.shodan.io) | free | limited query credits |
| [ipinfo.io](https://ipinfo.io) | free | monthly limits |
| [ip-api.com](https://ip-api.com) | none | the free endpoint is **for non-commercial use only** |
| RDAP ([rdap.org](https://rdap.org)), WHOIS | none | |
| [crt.sh](https://crt.sh) | none | |
| DNSBL (Spamhaus, SpamCop, Barracuda, SURBL…) | none | Spamhaus forbids queries through public resolvers and commercial use above the free thresholds |
| DNS-over-HTTPS ([Cloudflare](https://cloudflare-dns.com), [Google](https://dns.google)) | none | used only if the system DNS does not work |
| [ipify](https://www.ipify.org) | none | to find the public IP of the computer |
| URL shorteners (bit.ly and similar) | none | read only to see the redirect; the final page is never opened |

## Logo and font

The logo and the icons are © 2026 Andrea Cumini and are covered by the same license as the program.
The logo was drawn with the **Panchang** font (Indian Type Foundry,
[Fontshare Free EULA](https://www.fontshare.com/licenses/itf-ffl)), which allows its use in logos.
`tools/make_logo.py` regenerates it if the font is installed. The font file is not included in
the repository.

## Compatibility check

- **No incompatibility found.** All libraries have licenses compatible with the GPLv3
  (MIT, BSD, ISC, Apache-2.0, MPL-2.0, LGPL, GPL-3.0). The GPL-3.0 packages (extract-msg,
  pcodedmp) are optional and have the same license as EmailSnex.
- **The additional attribution terms** (section 7(b) and 7(c) of the GPLv3, see `NOTICE`) apply
  only to the code written by the author of EmailSnex, not to the third-party components.
- **Commercial use**: the program can be used commercially, but some data and services cannot,
  or only within limits: ip-api.com (free endpoint), the VirusTotal public API, Google Safe
  Browsing, Spamhaus (DNSBL and DROP lists). An organization that uses EmailSnex for business
  must turn these off or buy the paid plans.
- **Windows build**: whoever distributes `EmailSnex.exe` must also offer the source code (GPLv3,
  section 6) and include `LICENSE`, `NOTICE` and this file.
