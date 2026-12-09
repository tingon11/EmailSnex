# Changelog

The most recent section is used by `tools/build_exe.py` as the release notes
(`dist/release-notes-<version>.md`): first a one-line introduction, then the list of changes.

## 1.0.0

First public release of EmailSnex: a Windows program to assess the risk of an email. Open the message file and EmailSnex tells you how dangerous it is and why: it rebuilds the route between the servers, verifies SPF, DKIM, DMARC and ARC itself, examines links and attachments and shows everything on a map and a graph. The file is never modified and links and attachments are never opened or run.

### What's included
- **Formats**: `.eml`, Outlook `.msg`, Apple Mail `.emlx`, `.mbox` (choose the message), `.zip`, and pasted headers.
- **0–5 danger scale** with the list of indicators that raised the score, each one explained.
- **Verified authentication**: SPF (RFC 7208), DKIM with RSA and Ed25519, DMARC with alignment, ARC chain, plus the verdicts written by the servers.
- **Route, Map and Graph**: every `Received` hop with delays, IP location and ASN (DB-IP Lite), cloud, VPN and Tor networks, reputation lists; servers without an IP show the reason.
- **Links and attachments**: text different from the destination, shorteners and redirects read without opening them, real file type, double extensions, Office macros (oletools), PDF JavaScript, nested and encrypted archives, QR codes (zxing-cpp).
- **Deep analysis**: step-by-step DKIM/ARC, timeline anomalies, domain age and certificates, look-alike domains and display names, HTML body tricks, mail client fingerprint.
- **Online services** (optional, free keys): VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan.io, AlienVault OTX, Shodan, ipinfo.io, RDAP, DNSBL. Only indicators are sent, never the email text.
- **Hash of the email file** (MD5, SHA-1, SHA-256) in the summary, the reports and the IOC exports, as a chain of custody.
- **Reports and exports**: one *Create report* button for HTML + PDF, JSON export, IOCs as STIX 2.1 and MISP, saved attachments with disarmed extensions.
- **Compare emails**: shared infrastructure and groups of the same campaign, with an HTML report.
- **Interface and user manual in 9 languages** (English, Italian, German, French, Spanish, Dutch, Polish, Greek, Albanian), with annotated screenshots, opened with the 📖 Manual button.
