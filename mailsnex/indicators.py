# EmailSnex — indicatori di email falsa o pericolosa.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Segnali di spoofing, phishing e malware, ognuno con dei punti; la somma dà il livello di
pericolosità (risk.level_of), con la stessa scala di colori di DroidSnex / PCSnex.

Nessun segnale da solo prova che un'email è falsa (le newsletter, per esempio, hanno spesso
Return-Path diverso dal From): conta l'insieme, e il dettaglio di ogni voce spiega perché.
"""
from __future__ import annotations

import datetime as dt
import re

from . import received as R
from . import risk
from .i18n import tr, tr_parts
from .deep.online import DEEP_SERVICES
from .domains import BRAND_NAMES, BRANDS, aligned, brand_as_written, brand_owns, domain_of, lookalike, org_domain

URGENCY = re.compile(
    r"(?i)\b(urgente|immediatamente|entro 24 ore|entro 48 ore|account (?:sospeso|bloccato|limitato)|verifica(?:re)? (?:il tuo|i tuoi|l'account|account)|"
    r"conferma(?:re)? (?:i tuoi dati|la tua identit)|aggiorna(?:re)? (?:i dati|il metodo di pagamento)|password scad|"
    r"ultimo avviso|pagamento (?:rifiutato|non riuscito|in sospeso)|pacco (?:in giacenza|bloccato)|rimborso|"
    r"bonifico urgente|cambio (?:iban|coordinate bancarie)|nuovo iban|"
    r"urgent|immediately|account (?:suspended|locked|limited)|verify your (?:account|identity)|confirm your|"
    r"password (?:expires|expired)|final notice|payment (?:failed|declined)|unusual (?:sign-in|activity)|"
    r"wire transfer|gift cards?|invoice attached|you have won|hai vinto|lottery|"
    r"(?:placed|put) on hold|temporarily (?:suspended|restricted|locked|disabled|on hold)|pending deposits?|"
    r"restor(?:e|ing) (?:your|the) account|precautionary measure|complaint (?:has been )?received|"
    r"temporaneamente (?:sospes[oa]|bloccat[oa]|limitat[oa])|misura precauzionale|ripristinare (?:il tuo |l')?account|"
    r"reclamo ricevuto|final reminder|permanent(?:ly)? (?:loss|lose|lost|deleted)|loss of access|lose access|"
    r"will be (?:permanently )?(?:deleted|suspended|closed|terminated|deactivated)|ultimo promemoria|"
    r"perdita (?:definitiva|permanente)|verr[àa] (?:definitivamente )?(?:sospes[oa]|cancellat[oa]|chius[oa]|eliminat[oa]|disattivat[oa]))\b")
CREDENTIALS = re.compile(r"(?i)\b(password|credenziali|login|accedi|sign in|codice otp|pin|cvv|numero della carta|card number)\b")
BAD_MAILERS = re.compile(r"(?i)(phpmailer|swiftmailer|mass ?mail|bulk|atomic mail|sendblaster|gammadyne|leaf ?php|"
                         r"the bat! v[123]\.|outlook express 6|microsoft cdo|php/|python-urllib|king ?mailer)")
FREE_TLD = re.compile(r"(?i)\.(top|xyz|click|link|online|site|live|shop|icu|buzz|rest|cfd|sbs|monster|gq|tk|ml|cf|ga|work|"
                      r"loan|men|date|download|review|country|stream|racing|win|bid|zip|mov)$")


def evaluate(rep) -> None:
    from .analyzer import Indicator
    out: list[Indicator] = []

    def add(points: int, cat: str, title: str, detail: str = "", ref: str = "") -> None:
        out.append(Indicator(points, cat, title, detail, ref))

    fd = rep.from_domain
    online = rep.online
    # ------------------------------------------------------------ autenticazione
    spf, dmarc = rep.spf, rep.dmarc
    # mittente autenticato: DMARC pass vuol dire che il dominio del From ha davvero spedito il messaggio
    authenticated = bool(online and dmarc and dmarc.result == "pass")
    own = set()
    if authenticated and fd:
        own.add("domain:" + org_domain(fd))
        own.update("domain:" + org_domain(d.domain) for d in rep.dkim if d.result == "pass" and d.domain)
        if spf and spf.result == "pass" and spf.ip:
            own.add("ip:" + spf.ip)
    if online and spf:
        pts = {"fail": 3, "softfail": 2, "none": 1, "neutral": 1, "permerror": 1, "temperror": 0}.get(spf.result, 0)
        if pts or spf.result == "temperror":
            add(pts, "Autenticazione", tr('SPF {a}', a=spf.result),
                (tr("l'IP {a} non è autorizzato a spedire per {b}", a=spf.ip, b=spf.domain) if spf.result in ("fail", "softfail")
                 else tr_parts(spf.reason) or tr('{a}: nessuna autorizzazione esplicita', a=spf.domain)), "spf")
    if online:
        if not rep.dkim:
            add(1, "Autenticazione", tr('Nessuna firma DKIM'), tr('il messaggio non è firmato dal dominio mittente'), "dkim")
        for d in rep.dkim:
            if d.result == "fail":
                add(2, "Autenticazione", tr('DKIM non valida ({a})', a=d.domain), tr_parts(d.reason), "dkim")
            elif d.result == "permerror":
                add(1, "Autenticazione", tr('DKIM non verificabile ({a})', a=d.domain or '?'), tr_parts(d.reason), "dkim")
            elif d.result == "pass" and d.reason:
                add(0, "Autenticazione", tr('DKIM valida ma debole ({a})', a=d.domain), tr_parts(d.reason), "dkim")
        if dmarc:
            if dmarc.result == "fail":
                pts = 4 if dmarc.policy in ("reject", "quarantine") else 3
                add(pts, "Autenticazione", tr('DMARC fail (politica {a})', a=dmarc.policy or 'none'),
                    tr('né SPF né DKIM sono allineati al dominio del From ({a}): {b}. Il dominio chiede di: {c}', a=fd, b=tr_parts(dmarc.reason), c=tr(dmarc.disposition)), "dmarc")
            elif dmarc.result == "none" and fd:
                add(1, "Autenticazione", tr('Dominio senza DMARC'), tr_parts(dmarc.reason), "dmarc")
    # quello che hanno visto i server del destinatario (vale anche offline)
    top = rep.auth_results[:6]
    for e in top:
        if e.header.lower() == "authentication-results" and e.method in ("spf", "dkim", "dmarc") and \
                e.result in ("fail", "softfail", "permerror"):
            if online and ((e.method == "spf" and spf and spf.result in ("fail", "softfail")) or
                           (e.method == "dmarc" and dmarc and dmarc.result == "fail")):
                continue
            add(2 if not online else 1, "Autenticazione", f"{e.authserv}: {e.method}={e.result}",
                tr("verdetto scritto dal server che ha ricevuto l'email") + (f" ({e.comment})" if e.comment else ""), "ar")
    if rep.arc and rep.arc.instances and rep.arc.chain == "fail":
        add(1, "Autenticazione", tr('Catena ARC non valida'), tr_parts(rep.arc.reason) or tr('una firma ARC non è valida'), "arc")
    # ------------------------------------------------------------ identità
    name, addr = rep.from_name, rep.from_addr
    if not addr:
        add(3, "Identità", tr('Header From mancante o senza indirizzo'))
    m = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name or "")
    if m and not aligned(m.group(1), fd):
        add(3, "Identità", tr('Il nome visualizzato contiene un altro indirizzo'),
            tr("si mostra come «{a}» ma l'indirizzo vero è {b}", a=name, b=addr), "from")
    low_name = (name or "").lower()
    for b in BRANDS:
        bn = b.split(".")[0]
        if len(bn) >= 4 and re.search(rf"\b{re.escape(bn)}\b", low_name) and fd and org_domain(fd).split(".")[0] != bn \
                and not aligned(fd, b):
            add(2, "Identità", tr('Il nome visualizzato richiama {a} ma il dominio è {b}', a=brand_as_written(bn, name), b=fd),
                f"«{name}» <{addr}>", "from")
            break
    else:
        # marchi il cui nome non è quello del dominio (QuickBooks -> intuit.com, OneDrive -> microsoft.com…)
        low_sp = " " + re.sub(r"[^a-z0-9]+", " ", low_name) + " "
        for bn in BRAND_NAMES:
            if f" {bn} " in low_sp and fd and not brand_owns(bn, fd) and not any(aligned(fd, b) for b in BRANDS if b.split(".")[0] == bn):
                add(2, "Identità", tr('Il nome visualizzato richiama {a} ma il dominio è {b}', a=brand_as_written(bn, name), b=fd),
                    f"«{name}» <{addr}>", "from")
                break
    la = lookalike(fd) if fd else None
    if la:
        add(4, "Identità", tr('Dominio del mittente simile a {a}', a=la[0]), f"{fd}: {la[1]}", "from")
    if fd and org_domain(fd) in {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "libero.it", "icloud.com"} and \
            re.search(r"(?i)\b(bank|banca|poste|amazon|paypal|apple|microsoft|support|assistenza|servizio clienti|"
                      r"agenzia|inps|ufficio|security|sicurezza|admin|amministrazione)\b", name or ""):
        add(2, "Identità", tr('Nome da azienda o ufficio ma casella di webmail gratuita'), f"«{name}» <{addr}>", "from")
    rt = rep.reply_to
    if rt and domain_of(rt) and fd and not aligned(domain_of(rt), fd):
        add(2, "Identità", tr('Le risposte vanno a un altro dominio (Reply-To)'), tr('From {a} → Reply-To {b}', a=fd, b=rt), "reply_to")
    rp = rep.return_path
    if rp and domain_of(rp) and fd and not aligned(domain_of(rp), fd):
        add(1, "Identità", tr('Busta (Return-Path) di un altro dominio'),
            tr('{a} ≠ {b} (normale per newsletter e servizi di invio, sospetto per un privato)', a=domain_of(rp), b=fd), "return_path")
    if rep.sender and domain_of(rep.sender) and fd and not aligned(domain_of(rep.sender), fd):
        add(0, "Identità", tr('Header Sender diverso dal From'), tr('Sender {a}', a=rep.sender), "sender")
    if not rep.message_id:
        add(1, "Identità", tr('Message-ID mancante'), tr('quasi tutti i programmi di posta lo aggiungono'))
    else:
        mid = re.search(r"@([^>\s]+)>?$", rep.message_id)
        if mid and fd and not aligned(mid.group(1), fd) and not _known_mid(mid.group(1)):
            add(0, "Identità", tr('Message-ID generato da un altro dominio'), tr('{a}  (From: {b})', a=rep.message_id, b=fd))
    if fd and online and fd in rep.domain_dns:
        info = rep.domain_dns[fd]
        if not [x for x in info.get("MX", []) if not x.startswith("errore")] and \
                not [x for x in info.get("A", []) if not x.startswith("errore")]:
            add(3, "Identità", tr('Il dominio {a} non riceve posta', a=fd), tr('nessun record MX né A: dominio inesistente o fittizio'))
    # ------------------------------------------------------------ date
    hops_dt = [h.date for h in rep.hops if h.date]
    if not rep.date:
        add(1, "Percorso", tr('Header Date mancante'))
    elif rep.date_dt and hops_dt:
        first, last = min(hops_dt), max(hops_dt)
        if rep.date_dt - last > dt.timedelta(hours=2):
            add(2, "Percorso", tr("Data dell'email nel futuro rispetto alla consegna"),
                tr('Date {a:%Y-%m-%d %H:%M %z}, ultimo server {b:%Y-%m-%d %H:%M %z}', a=rep.date_dt, b=last))
        elif first - rep.date_dt > dt.timedelta(days=1):
            add(1, "Percorso", tr("Molto tempo fra la data dell'email e il primo invio"),
                tr('{a}: data falsificata o messaggio rispedito', a=R.fmt_delay((first - rep.date_dt).total_seconds())))
    elif rep.date and not rep.date_dt:
        add(1, "Percorso", tr('Header Date non conforme'), rep.date)
    # ------------------------------------------------------------ percorso
    if not rep.hops and not rep.source.headers_only:
        add(1, "Percorso", tr('Nessun header Received'), tr('il messaggio non è passato da server di posta (bozza, export o falso)'))
    for h in rep.hops:
        if h.delay is not None and h.delay < -60:
            add(2, "Percorso", tr('Passaggio {a}: data prima del passaggio precedente', a=h.index),
                tr('{a}: orologio di un server sbagliato o Received inventati', a=R.fmt_delay(h.delay)), f"hop{h.index}")
    if rep.nodes:
        origin = next((n for n in rep.nodes if n.public and n.role in ("origin", "sender")), None)
        if origin:
            if origin.reputation:
                add(4 if "tor" in origin.reputation else 2, "Percorso", tr('IP di invio in lista: {a}', a=origin.reputation),
                    f"{origin.ip} {origin.name}", "node")
            if not origin.rdns and online and origin.ip:
                add(1, "Percorso", tr('IP di invio senza reverse DNS'), tr('{a}: i server di posta seri hanno un PTR', a=origin.ip), "node")
    first_ext = next((h for h in rep.hops if h.from_ip and R.is_public(h.from_ip)), None)
    if first_ext:
        helo = first_ext.from_helo.strip("[]")
        if R.valid_ip(helo) or not helo or "." not in helo:
            add(1, "Percorso", tr('Il primo server si presenta con un nome non valido'),
                tr('HELO «{a}» da {b} (tipico di PC infetti e script)', a=first_ext.from_helo or '—', b=first_ext.from_ip), f"hop{first_ext.index}")
    for hdr, val, _ip in rep.origin_hints:
        if hdr.lower() in ("x-php-originating-script", "x-source", "x-source-args"):
            add(2, "Percorso", tr('Spedita da uno script su un sito web'), tr('{a}: {b} (sito compromesso o form abusato)', a=hdr, b=val))
            break
    if rep.mailer and BAD_MAILERS.search(rep.mailer):
        add(1, "Percorso", tr('Programma di invio tipico di spam o script'), rep.mailer)
    # ------------------------------------------------------------ contenuto
    c = rep.content
    hits = {}
    for ln in c.links:
        for note in ln.notes:
            hits.setdefault(note.split(" ma porta")[0].split(" (")[0] if "mostra" not in note else "testo≠destinazione",
                            []).append((ln, note))
    POINTS = {"testo≠destinazione": 3, "indirizzo IP al posto del nome": 2, "URL accorciato": 1, "link javascript": 2,
              "dominio internazionale": 2, "'@' nell'indirizzo": 3, "parole da phishing su un dominio a basso costo": 2,
              "ospitato su un servizio gratuito spesso usato per phishing": 2, "link data:": 2}
    for key, lst in hits.items():
        pts = POINTS.get(key, 0)
        ln, note = lst[0]
        more = tr(" (+{a} altri)", a=len(lst) - 1) if len(lst) > 1 else ""
        note = tr_parts(note)
        if key == "non cifrato (http)":
            continue
        add(pts, "Contenuto", note[0].upper() + note[1:] + more, ln.url[:200], "link")
    for h, info in rep.link_hosts.items():
        if info.get("lookalike"):
            add(3, "Contenuto", tr('Link a un dominio civetta: {a}', a=h), info["lookalike"], "link")
        if info.get("reputation"):
            pts = 5 if "malware" in info["reputation"] else 1
            add(pts, "Contenuto", tr('Link a dominio in lista: {a}', a=h), info["reputation"], "link")
    for ln in c.links:
        if ln.host and FREE_TLD.search(ln.host) and not any("basso costo" in n for n in ln.notes):
            add(1, "Contenuto", tr('Link su estensione economica ({a})', a=ln.host.rsplit('.', 1)[-1]), ln.url[:200], "link")
            break
    if c.forms:
        add(2, "Contenuto", tr("Modulo (form) dentro l'email"), tr('chiede di inserire dati direttamente nel messaggio'))
    if c.scripts:
        add(2, "Contenuto", tr('JavaScript nel corpo HTML'), tr('{a} script', a=c.scripts))
    if c.hidden_text:
        if authenticated:
            add(0, "Contenuto", tr("Testo nascosto nell'HTML"),
                tr("di solito è l'anteprima (preheader) delle newsletter; il mittente è autenticato"))
        else:
            add(1, "Contenuto", tr("Testo nascosto nell'HTML"), tr('può servire a ingannare i filtri antispam'))
    if c.tracking_pixels:
        add(0, "Contenuto", tr('Pixel di tracciamento'), tr('{a} immagini 1×1: avvisano il mittente quando apri', a=c.tracking_pixels))
    text = (rep.subject or "") + "\n" + (c.text or "")[:20000]
    urg = sorted({m.group(0).lower() for m in URGENCY.finditer(text)})
    if urg:
        add(1 if len(urg) < 3 else 2, "Contenuto", tr('Linguaggio di urgenza o pressione'), ", ".join(urg[:6]))
    if CREDENTIALS.search(text) and c.links:
        add(1, "Contenuto", tr('Chiede credenziali o dati di pagamento'), tr('e contiene link'))
    # ------------------------------------------------------------ allegati
    for a in c.attachments:
        for note in a.notes:
            pts = 4 if any(k in note for k in ("eseguibile", "doppia estensione", "RLO", "HTML")) else \
                3 if any(k in note for k in ("macro", "password", "pericolos", "JavaScript", "avvio")) else 2
            if "tipo di file pericoloso (.svg)" in note or "(.htm" in note:
                pts = 3
            add(pts, "Allegati", f"{a.filename}: {tr_parts(note)}", tr('SHA-256 {a}', a=a.sha256), "attachment")
    # ------------------------------------------------------------ servizi esterni
    for key, res in (rep.intel or {}).items():
        kind, _, val = key.partition(":")
        mine = key in own or (kind == "domain" and f"domain:{org_domain(val)}" in own)
        for svc, r in res.items():
            v = r.get("verdict")
            if svc in DEEP_SERVICES:            # crt.sh e redirect: li valuta l'analisi approfondita (deep/online.py)
                continue
            if mine and v in ("malicious", "suspicious"):
                # il dominio / server del mittente autenticato: le liste generiche citano spesso anche i grandi
                # servizi legittimi (LinkedIn, Google…). Si mostra, ma pesa poco
                add(2 if v == "malicious" else 0, "Servizi esterni", tr('{a}: {b} citato', a=svc, b=val[:80]),
                    r.get("summary", "") + tr(' · è il mittente autenticato (DMARC pass): da verificare a mano'), key)
            elif v == "malicious":
                add(4, "Servizi esterni", tr('{a}: {b} segnalato', a=svc, b=key.split(':', 1)[1][:80]), r.get("summary", ""), key)
            elif v == "suspicious":
                add(2 if svc not in ("RDAP",) else 3, "Servizi esterni", tr('{a}: {b} sospetto', a=svc, b=key.split(':', 1)[1][:80]),
                    r.get("summary", ""), key)
    # ------------------------------------------------------------ analisi approfondita (mailsnex/deep)
    try:
        from .deep import all_findings
        for x in all_findings(rep):
            add(x["points"], x["category"], x["title"], x.get("detail", ""), x.get("ref", ""))
    except Exception as e:  # noqa: BLE001 - gli indicatori di base restano validi
        rep.notes.append(f"analisi approfondita: {e}")
    out.sort(key=lambda i: -i.points)
    rep.indicators = out
    rep.score = sum(i.points for i in out)
    rep.level = risk.level_of(rep.score)
    # pericolosità dei nodi della mappa: reputazione + lista dell'IP nei servizi esterni
    for n in rep.nodes + getattr(rep, "extra_nodes", []):
        lvl = 0
        if n.reputation:
            lvl = 4 if "tor" in n.reputation else 2
        for svc, r in (rep.intel or {}).get(f"ip:{n.ip}", {}).items():
            lvl = max(lvl, {"malicious": 4, "suspicious": 2}.get(r.get("verdict"), 0))
        if n.role in ("origin", "sender") and rep.spf and rep.spf.ip == n.ip and rep.spf.result in ("fail", "softfail"):
            lvl = max(lvl, 3)
        n.risk = lvl


def _known_mid(dom: str) -> bool:
    d = dom.lower()
    return any(d.endswith(x) for x in ("google.com", "gmail.com", "outlook.com", "prod.outlook.com", "amazonses.com",
                                       "sendgrid.net", "mailchimp.com", "mcsv.net", "mandrillapp.com", "sparkpostmail.com",
                                       "mailgun.org", "mail.yahoo.com", "smtp-relay", "exacttarget.com", "salesforce.com",
                                       "hubspot.com", "zendesk.com", "mailjet.com", "brevo.com", "sendinblue.com",
                                       "apple.com", "icloud.com", "libero.it", "mx.aruba.it", "localhost", "mtasv.net",
                                       "postmarkapp.com"))
