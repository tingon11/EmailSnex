# EmailSnex — User manual

## What it is for

EmailSnex is used to **assess the risk of an email**. When you receive a message that doesn't look right (a bank asking you to confirm your password, a courier asking for a small payment, an unexpected invoice attached), EmailSnex helps you find out, before you click or reply, whether it is phishing, a scam or a legitimate message.

You give it the email file and you get:

- a **risk level from 0 to 5**, from “no signal” to “dangerous” (see [The danger scale](#5-the-danger-scale));
- the **reasons** for the verdict, that is the indicators found, each one explained;
- the **evidence**: where the email came from, who really sent it, where the links lead, what the attachments contain;
- an HTML and PDF **report** to keep or to send to whoever handles security.

It is meant both for non-experts who want a clear answer and for people who analyse emails for a living.

EmailSnex analyses a suspicious email and tells you how dangerous it is and why. It rebuilds the route between the servers, checks authentication (SPF, DKIM, DMARC, ARC), examines links and attachments and puts everything on a map and a graph. It works **read-only**: the file is not modified, links are not opened and attachments are never run.

The orange numbers on the pictures match the numbered lists in the text.

## Contents

1. [Before you start](#1-before-you-start)
2. [First start: language and terms of use](#2-first-start-language-and-terms-of-use)
3. [The main window](#3-the-main-window)
4. [Opening an email](#4-opening-an-email)
5. [The danger scale](#5-the-danger-scale)
6. [Summary](#6-summary)
7. [Indicators](#7-indicators)
8. [Route](#8-route)
9. [Map](#9-map)
10. [Graph](#10-graph)
11. [Authentication](#11-authentication)
12. [Headers](#12-headers)
13. [Links](#13-links)
14. [Attachments](#14-attachments)
15. [In depth](#15-in-depth)
16. [External services](#16-external-services)
17. [DNS](#17-dns)
18. [Settings](#18-settings)
19. [Reports and exports](#19-reports-and-exports)
20. [Comparing several emails](#20-comparing-several-emails)
21. [The manual](#21-the-manual)
22. [Information and licenses](#22-information-and-licenses)
23. [Tips and common problems](#23-tips-and-common-problems)

---

## 1. Before you start

EmailSnex runs on Windows 10 and 11 and installs nothing in the system.

Formats you can open:

- `.eml` (the standard format, which almost every mail program can save);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (an archive with several messages: you choose which one to analyse);
- `.zip` containing an email;
- `.txt` with the headers only.

For a complete analysis use the **original file**: a forwarded email loses the headers of whoever sent it and shows only your own server.

With the switches off the analysis is **completely offline**: no request leaves the PC. The online features (DNS and external services) only start if you turn them on.

## 2. First start: language and terms of use

The first time, a window appears that cannot be closed or moved behind the others.

![Language choice](01-language.png)

1. **Choose the language**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά or Shqip. You can change it later in Settings.

![Terms of use](02-terms.png)

1. **Read the terms of use** in the chosen language.
2. **I accept** becomes active only after you scroll the text to the end.
3. **I decline** closes the program.

The acceptance is saved: the window only comes back if the terms change version. You can read the terms again from Settings and from [Information and licenses](#22-information-and-licenses).

## 3. The main window

![Main window](03-main.png)

1. **Open email…** (Ctrl+O) chooses the file to analyse. See [Opening an email](#4-opening-an-email).
2. **Paste headers…** analyses headers copied from your mail program, without a file.
3. **Re-analyse** (F5) runs the analysis of the same file again, for example after turning on DNS queries.
4. **Compare emails…** looks for what several emails have in common. See [Comparing several emails](#20-comparing-several-emails).
5. **Query services** sends domains, IPs, URLs and hashes to the external services (never the content of the email). Below it you see which services are active. See [External services](#16-external-services).
6. **Data**: **Create report**, **Export JSON**, **Export IOCs (STIX · MISP)**, **Save attachments…** and **Open export folder**. See [Reports and exports](#19-reports-and-exports).
7. **Options**: **DNS queries (online)** really verifies SPF, DKIM and DMARC and looks up the server names; **Automatic external services** queries the services for every email you open.
8. **Status**: the result of SPF, DKIM, DMARC, ARC and the danger level, always in view.
9. The name of the open email. The 📂 button opens another file.
10. **Manual** (F1) opens this manual.
11. **OFFLINE** or **ONLINE · DNS**, and the verdict with its points.
12. The cards at the top summarise the email: **Danger**, **SPF · DKIM · DMARC**, **Hops** (servers crossed), **Delivery time**, **Indicators** and **Links · attachments**.
13. The analysis tabs: Settings, Summary, Indicators, Route, Map, Graph, Authentication, Headers, Links, Attachments, In depth, Services and DNS. The number next to the name tells how many items it holds.
14. **Details**: everything known about the row selected in a table, the point on the map or the node of the graph.
15. **Log**: what the program did, step by step, with errors in red.
16. The bar at the bottom shows the last message. On the right are the keyboard shortcuts and the **Information and licenses** link.

Every new email or comparison clears all the screens of the previous data.

## 4. Opening an email

- **Open email…** (Ctrl+O): choose a `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` or `.txt` file. With an `.mbox` the list of messages appears; the **Another message from the mbox** button then lets you pick another one.
- You can also open a file by dragging it onto the EmailSnex icon.
- **Paste headers…** opens a window where you paste the headers (or the whole message):

![Paste headers](18-paste.png)

1. Where to find the headers: in Gmail ⋮ → **Show original**; in Outlook **File → Properties → Internet headers**; in Outlook on the web ⋯ → **View → View message details**.
2. Paste the text here.
3. **Analyse** starts the analysis.
4. **Cancel** closes the window.

Without the body of the message, links and attachments are missing: route, authentication and headers are analysed anyway.

## 5. The danger scale

Each indicator found is worth some points. The total gives the level from 0 to 5:

| Level | Points | Meaning |
|---|---|---|
| 0 | 0 | no signal |
| 1 | 1–2 | some unusual detail |
| 2 | 3–4 | look at it carefully |
| 3 | 5–7 | suspicious |
| 4 | 8–11 | very suspicious |
| 5 | 12 or more | dangerous |

Valid SPF, DKIM and DMARC only say that the email really was sent by the sender's domain, not that the domain can be trusted. Many phishing emails use domains bought a few days earlier and correctly authenticated: that is why the age of the domains, names imitating well-known brands, links and attachments also count.

A low score does not guarantee that the email is safe.

## 6. Summary

![Summary](04-summary.png)

1. **The verdict**: level, points and number of indicators. Below it are the most serious indicators.
2. **The scale** used for the level, with this email's level highlighted.
3. **Sender and recipients**: subject, sender (From), recipients, Reply-To, Return-Path, date, Message-ID and the program used to send it.
4. Values in orange are **suspicious**: here the replies would go to a Gmail address different from the sender.
5. **Authentication**: the summary of SPF, DKIM, DMARC and ARC. Further down are the **route** between the servers and the **content** (text, HTML, links, attachments).

At the bottom of the summary, in the **File** part, you find the file's name, format, size and path and its **MD5, SHA-1 and SHA-256 hashes**. They are computed on the file exactly as it is on disk, before any processing, and serve as a **chain of custody**: anyone who recomputes the hash of the same file (for example with `certutil -hashfile file.eml SHA256` on Windows) must get the same value, so you can prove that the analysed file is exactly the one received and that it has not been changed. For .msg, .mbox and .zip files there is also the **SHA-256 of the message** actually analysed, extracted from the file.

## 7. Indicators

![Indicators](05-indicators.png)

1. **Points**: how much the indicator weighs on the danger level.
2. **Category**: Identity, Route, Authentication, Content, Attachments or External services.
3. **Indicator**: what was found, in plain words.
4. **Detail**: the evidence (the header, the link, the hash…).
5. **Details**: select a row to read the full explanation.

Indicators are sorted from the most serious. The colour of the row follows the danger scale.

## 8. Route

![Route](06-route.png)

1. **#**: the order of the hops, from the sender to the recipient.
2. **IP** of the server that handed the email to the next hop.
3. **Position** and **Org / ASN**: city, country and organisation that manages the IP.
4. **Delay** compared with the previous hop. A negative delay means a wrong clock or a forged header.
5. **Details** of the selected hop: declared name (HELO), reverse DNS, reputation of the IP, protocol, TLS encryption and the original text of the `Received` header.

A double click on a row opens the map. In the headers the route reads from bottom to top: EmailSnex already puts it in order.

## 9. Map

![Map](07-map.png)

1. **The legend**: route servers, recipient, link IPs and other IPs found in the headers, with the colours of the danger scale.
2. **The route of the email** is the orange line. The button at the top with the sender's domain hides it and shows it again.
3. **⧉** detaches the map into a separate window (handy with two screens). **Dock again** puts it back.
4. **◐** colours the countries crossed.
5. **A server**: the number is the hop, the colour is the danger level. Click on the point = details.
6. **Details** of the selected point.

The other buttons: **+** and **−** zoom in and out, **⌖** frames the route, **⌂** goes back to the initial view, **◯** shows the whole world. Drag with the mouse and zoom with the wheel.

To see cities and organisations you need the DB-IP database (see [Settings](#18-settings)); the detailed map with coasts, rivers and city names is also downloaded from Settings.

## 10. Graph

![Graph](08-graph.png)

1. **The legend**: the email in the middle, the server route in orange, suspicious items in red. Double click on a node = open or close its links.
2. **The buttons**: ⧉ detaches the graph into a window, **+** and **−** zoom, ⌂ fits the view, ⟳ recomputes the layout.
3. **Layout**: **Organic**, **Circular**, **Hierarchical** (default) and **Grid**. **Reduce crossings** rearranges the nodes so that fewer lines cross.
4. **Details** of the selected node.

The graph links the email to the servers, the domains (sender, Reply-To, Return-Path), the links and the attachments: you see at once what they have in common and where everything points.

## 11. Authentication

![Authentication](09-auth.png)

1. **SPF**: was the server that delivered the email authorised by the domain of the envelope (Return-Path)?
2. **DKIM**: the domain's cryptographic signatures, with the algorithm, the signed headers and the verification of the signature.
3. **DMARC**: what the domain of the visible sender (From) asks to do when SPF and DKIM fail, and whether the domains are aligned.
4. **ARC**: the authentication chain of forwarding servers (mailing lists, automatic forwards).

Further down are the **verdicts written by the servers on the way** (Authentication-Results). In offline mode SPF, DKIM and DMARC are not really verified: turn on **DNS queries (online)** and press F5.

## 12. Headers

![Headers](10-headers.png)

1. **Name** of the header. The ones important for the analysis are in colour.
2. **Value**, already decoded (subjects with accents and emoji too).
3. **Filter headers** shows only the headers that contain the text you type.
4. **Full source** opens the original message as it is.
5. **Details** of the selected header, in full length.

## 13. Links

![Links](11-links.png)

1. **URL** of the destination. Links behind redirects and trackers are "unrolled" to show where they really lead.
2. **Visible text**: what the person receiving the email reads. If it shows an address different from the real URL, it is a strong sign of phishing.
3. **Notes**: unencrypted links, an IP instead of the name, domains imitating brands, shortened URLs…
4. **Copy**, **VirusTotal ↗** and **urlscan ↗** copy the link or open its page on the service. The link itself is never opened.
5. **Details** of the selected link.

## 14. Attachments

![Attachments](12-attachments.png)

1. **Name** declared by the email.
2. **Real type**, read from the content of the file: a `.pdf.exe` is recognised as a Windows program.
3. **SHA-256**: the fingerprint of the file, to look up in antivirus services.
4. **MalwareBazaar ↗** and **VirusTotal ↗** look up the fingerprint on the service (the file is not sent).
5. **Save…** saves the selected attachment. Dangerous attachments get a defused extension (`_`), so they do not start with a double click.
6. **Details**: size, declared and real type, MD5, SHA-1 and SHA-256 hashes.

## 15. In depth

![In depth](13-deep.png)

1. **Attachments in depth**: Office macros, JavaScript and actions in PDFs, QR codes in images and PDFs, nested and password-protected archives.
2. **DKIM signatures and ARC chain**: who signed, what, with which key and whether the signature has expired.
3. **Timeline**: all the dates of the email in order, with time zone and delays. Dates in the future or going backwards point to forged headers.
4. **Domain age and certificates**: when the domains were registered and how many days before sending (needs the external services). A domain a few days old is a strong signal.

Further down: **domains and senders imitating** well-known brands or the domains to protect (swapped letters, characters from other alphabets), links hidden in the HTML, forms that send data, networks and hosting used, the structure of the message (forged headers, malformed MIME) and the program used to send it.

## 16. External services

**Query services** (or **Query now** in the tab) asks for information on the domains, IPs, URLs and hashes of the email. **Only these indicators are sent to the services, never the content of the email**.

![External services](14-intel.png)

1. **Indicator**: domain, IP, URL or hash.
2. **Service**: RDAP (domain age), DNSBL (blacklists), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Outcome**: malicious, suspicious, clean or unknown.
4. **Result**: the summary of the answer. Double click = opens the service's page.
5. **Query now** runs the query again.

Without keys only the free services that need no registration work (RDAP, DNSBL, urlscan, OTX). Free API keys are entered in [Settings](#18-settings). The results add indicators and can raise the danger level.

## 17. DNS

![DNS](15-dns.png)

1. **DNS of the domains**: the SPF, DMARC and MX records and the IPs of the domains of the email and of the links, plus the list of queries made.
2. Queries only start with **DNS queries (online)** on. The DNS server and the timeout are chosen in Settings.

## 18. Settings

![Settings](16-config.png)

1. **City and ASN databases of the IPs · DB-IP Lite**: without them the map stays empty. **Download / update** downloads it (about 70 MB, free), **Choose .mmdb file…** uses a file you already have.
2. **Vector map · city level**: **Download map** installs coasts, borders, rivers and city names.
3. **Dark map** changes the colours of the map.
4. **Reputation lists**: Tor nodes, trackers, malware, cloud ranges and the Public Suffix List. **Download / update lists** updates them.
5. **DNS and network**: DNS server, timeout, location from ip-api.com if the database is missing, keyless services and the **domains to protect** (your domains: EmailSnex flags whoever imitates them). **Save** confirms.

Every download starts only when you press the button and stops with **Cancel**. **Open data folder** and **Export folder** open the folders.

![Settings, second part](17-config-2.png)

1. **External services · API keys**: **Sign up ↗** opens the page to create the free account, **API key ↗** the one where you copy the key.
2. **Save keys** saves them in `config.json`. Do not share that file.
3. **Language**: the language of the interface.
4. **Terms of use** shows them again.
5. **Check for updates** checks, only when you press it, whether there is a new version. It downloads nothing.

## 19. Reports and exports

All files go to the export folder, with the name of the email and the date.

- **Create report** creates the report of the open email as two files with the same name, HTML and PDF, and opens the reports folder. The PDF is printed with Edge or Chrome; without a browser only the HTML is created.
- **Export JSON**: all the data of the analysis, for use with other programs.
- **Export IOCs (STIX · MISP)**: the indicators (domains, IPs, URLs, hashes, addresses) in the standard STIX 2.1 and MISP formats, to import into a threat intelligence platform.
- **Save attachments…**: saves all attachments in a folder; dangerous ones get a defused extension (`_`).
- **Open export folder** opens the folder.

The email file's hashes (MD5, SHA-1, SHA-256) are also written in the HTML and PDF report (**File hash** row), in the JSON (`file` section) and in the STIX and MISP IOCs, as a *file* object with the email's name: this keeps the report tied to the original file.

## 20. Comparing several emails

**Compare emails…** asks you to choose at least two emails (or an `.mbox` file). EmailSnex analyses them all and looks for what they have in common.

![Comparison](19-compare.png)

1. **The emails** compared, numbered, with level, subject and sender.
2. **Groups**: the emails that probably belong to the same campaign.
3. **Shared elements**: senders, servers, IPs, links, attachments, nearly identical text, forms, header order, forged headers… with the numbers of the emails that share them.
4. **HTML report** opens the report of the comparison, saved in the export folder.
5. **Export MISP** and **Export STIX** export the indicators of all the emails.

## 21. The manual

**Manual** at the top (or F1) opens this window.

![Manual](21-manual.png)

1. **Search the manual** (Ctrl+F): Enter goes to the next result, Shift+Enter to the previous one; ▼ and ▲ do the same.
2. **Contents**: click a chapter to jump to it.
3. Search results are highlighted; the current one is in yellow.

A click on a picture opens it at full size. Esc clears the search and, pressed again, closes the window.

## 22. Information and licenses

It opens from the **Information and licenses** link at the bottom right.

![Information and licenses](20-about.png)

It shows the version, the author and the license (GNU GPL v3), the third-party data and components with their licenses, the **Terms of use** and the full text of the licenses.

The license is the GPL v3 with an **additional attribution term** (section 7 of the GPLv3): whoever redistributes EmailSnex, modified or not, must keep the author's name and the copyright notices, and modified versions must be marked as such. The **NOTICE** button shows the full text of these terms, **All licenses** opens the list of third-party libraries, data and services.

## 23. Tips and common problems

- **Use the original file.** A forwarded email loses the headers of whoever sent it.
- **Headers written by the sender can be made up.** Only the `Received` headers added by the receiving servers, at the top of the message, can be trusted.
- **The map is empty.** The city database is missing: download it in Settings.
- **SPF, DKIM and DMARC show "—".** You are offline: turn on **DNS queries (online)** and press F5.
- **Some servers have no IP.** The message in Details explains why: the server did not write its address, used an internal name of the provider's network, or the name does not exist in public DNS.
- **The PDF is not created.** Edge or Chrome must be installed: the HTML report is still there and can be printed to PDF from the browser.
- **A low score guarantees nothing.** Always be wary of links, attachments and unusual requests, especially for money or passwords.
