# EmailSnex

*[English](README.md) · Italiano*

Analisi forense di un'email, con la stessa grafica di PCSnex e DroidSnex (stile AndrOsint):
apri il file del messaggio e EmailSnex ricostruisce il percorso fra i server, verifica davvero
SPF / DKIM / DMARC / ARC con il DNS, cerca i segnali di falso e di phishing, mostra il tragitto
su **mappa** e su **grafo** e, se vuoi, interroga servizi esterni gratuiti (VirusTotal, AbuseIPDB,
abuse.ch…).

Il file non viene modificato e nulla viene aperto o eseguito: link e allegati si analizzano soltanto.

## Avvio

```
pip install -r requirements.txt
python gui.py                      # interfaccia
python gui.py email.eml            # apre subito un file
python run.py email.eml --html     # riga di comando, con report HTML in captures/
python run.py email.eml --pdf      # report PDF (A4, stampato da Edge o Chrome)
python run.py email.eml --stix --misp        # indicatori (IOC) in STIX 2.1 e come evento MISP
python run.py a.eml b.eml c.eml --compare    # confronto: campagne e infrastrutture in comune
```

Serve Python 3.10 o più recente. Solo `customtkinter` e `pillow` sono indispensabili; gli altri
pacchetti di `requirements.txt` sono facoltativi ma consigliati.

## Formati

| Formato | Note |
|---|---|
| `.eml` | messaggio MIME standard (Thunderbird, Outlook "Salva con nome", Gmail "Scarica messaggio") |
| `.msg` | Outlook; completo con `extract-msg`, ridotto con `olefile` |
| `.emlx` | Apple Mail |
| `.mbox` / `.mbx` | più messaggi: si sceglie quale analizzare |
| `.zip` | archivio con dentro uno dei formati sopra |
| `.txt` / testo incollato | solo header (Gmail: ⋮ → Mostra originale; Outlook: File → Proprietà) |

## Cosa analizza

- **Percorso**: ogni `Received` (chi ha passato il messaggio a chi, quando, HELO, reverse DNS,
  protocollo, TLS, ritardi), più `X-Originating-IP` e gli altri header di origine.
- **IP**: città e ASN (DB-IP Lite), range cloud, nodi Tor, PTR, liste di reputazione.
- **Autenticazione verificata**: SPF valutato secondo RFC 7208 (include, redirect, macro, limite
  dei 10 lookup), firme DKIM controllate crittograficamente (RSA ed Ed25519, canonicalizzazione
  simple/relaxed), DMARC con allineamento e dominio organizzativo, catena ARC. Accanto ci sono i
  verdetti scritti dai server (`Authentication-Results`, `Received-SPF`).
- **Segnali di falso**: domini civetta (paypa1, pay-pal-secure, IDN/punycode), nome visualizzato
  con un altro indirizzo, Reply-To e Return-Path diversi, date incoerenti, dominio senza MX,
  Message-ID e programma di invio sospetti, dominio registrato da poco (RDAP).
- **Link**: testo visibile diverso dalla destinazione, URL accorciati, IP al posto del dominio,
  `@` nell'URL, domini in liste malware.
- **Allegati**: MD5 / SHA-1 / SHA-256, tipo reale dai primi byte, doppie estensioni, eseguibili,
  macro nei documenti Office, contenuto degli archivi.
- **Pericolosità** da 0 a 5 con gli stessi colori di PCSnex.

### Analisi approfondita (scheda "Approfondimento" e sezione del report)

- **Allegati in profondità**: tipo reale contro estensione, macro VBA/XLM con avvio automatico e
  comandi sospetti (`oletools`), modelli remoti, DDE, Equation Editor, PDF con JavaScript anche
  offuscato o compresso, archivi annidati o cifrati (ZIP, RAR, 7z, ISO, TAR…) con la password
  cercata nel testo dell'email, collegamenti LNK, HTML smuggling, codici QR nelle immagini
  (`zxing-cpp`). Gli hash interni finiscono fra gli indicatori per VirusTotal / MalwareBazaar.
- **DKIM e ARC verificati passo per passo**: header aggiunti dopo la firma, `l=` con testo non
  firmato, firme vecchie (replay), catena ARC con sigillo, firma del messaggio e cosa aveva visto
  ogni server di inoltro.
- **Cronologia**: salti di tempo fra i passaggi, date nel futuro o impossibili, giorno della
  settimana sbagliato, fusi orari incoerenti.
- **Età dei domini e certificati**: RDAP con ripiego su WHOIS e primo certificato HTTPS da
  crt.sh (solo con "Interroga servizi").
- **Imitazioni**: omoglifi e alfabeti misti, punycode, typosquatting (lettere scambiate, tasti
  vicini, bitsquatting, altra estensione), marchi noti e i tuoi domini (Config → Domini da
  proteggere, più quelli dei destinatari), nome visualizzato che imita un collega o un ruolo.
- **Link**: redirect leggibili senza aprire il link (SafeLinks, Proofpoint, Google…), shortener
  risolti senza visitare la pagina finale, URL nei QR code e nei PDF / HTML allegati.
- **Corpo HTML**: moduli che chiedono credenziali, testo e link nascosti, caratteri invisibili,
  pixel di tracciamento, script, meta refresh, parte di testo diversa da quella HTML.
- **Reti**: cloud / VPS, VPN, Tor, reti in Spamhaus ASN-DROP o bulletproof, server che si
  presenta come un provider ma usa la rete di un altro.
- **Impronta del programma di posta**: X-Mailer, User-Agent, formato del Message-ID e ordine
  degli header confrontati con il programma dichiarato.
- **Confronto fra email** (pulsante "Confronta email…" o `--compare`): elementi in comune e
  gruppi della stessa campagna, con report HTML. **Export IOC** in STIX 2.1 e MISP.

## Mappa e grafo

Sono gli stessi moduli di PCSnex: la mappa vettoriale Natural Earth mostra ogni server del
percorso con la linea del tragitto numerata; il grafo mette l'email al centro, i server in catena
con i ritardi, i domini del mittente, gli host dei link con i loro IP e gli allegati. Entrambi si
possono staccare in una finestra separata (⧉).

## Servizi esterni (facoltativi)

Le chiavi si inseriscono nel tab **Config** e restano in `config.json` (da non condividere).
Vengono inviati solo gli indicatori, mai il testo dell'email.

| Servizio | Chiave | Cosa controlla |
|---|---|---|
| VirusTotal | gratuita (4 richieste/minuto) | IP, domini, URL, hash |
| AbuseIPDB | gratuita | segnalazioni sugli IP |
| abuse.ch (URLhaus, MalwareBazaar, ThreatFox) | gratuita | URL, hash e IOC malware |
| Google Safe Browsing | gratuita | phishing e malware negli URL |
| urlscan.io | facoltativa | scansioni pubbliche dei domini |
| AlienVault OTX | facoltativa | pulse di threat intelligence |
| Shodan | gratuita | porte e servizi degli IP |
| ipinfo.io | gratuita | posizione e ASN |
| RDAP, DNSBL (Spamhaus, SpamCop, Barracuda, SURBL…) | nessuna | età dei domini, blacklist |

## Dati locali

I database DB-IP, la mappa a livello città, le liste di reputazione e la Public Suffix List si
scaricano dal tab **Config** nella cartella `data/` di EmailSnex. EmailSnex usa solo i propri dati, la propria configurazione
(`config.json`) e le proprie chiavi API: non legge nulla da PCSnex, DroidSnex o altri programmi.

## Logo

Le icone incluse sono provvisorie: con il carattere Panchang installato, `python tools/make_logo.py`
rigenera logo e icona nello stile di AndrOsint. `python tools/build_exe.py` crea `dist/EmailSnex/`
con PyInstaller.

## Manuale

Il manuale illustrato, con screenshot numerati, è in `docs/manual/<lingua>/MANUAL.md` in 9 lingue
e si apre dal pulsante **Manuale** del programma. `python tools/make_manual.py` rigenera gli screenshot.

## Licenza

EmailSnex è © 2026 Andrea Cumini - andrea@osintinfo.net - www.osintinfo.net ed è software libero
con licenza **GNU GPL v3 o successiva** (`LICENSE`), con questi termini aggiuntivi (sezione 7 della
GPLv3, testo completo in `NOTICE`):

- chi ridistribuisce il programma, modificato o no, deve **conservare il nome dell'autore e le note
  di copyright** nei sorgenti, nella finestra "Informazioni e licenze", in `NOTICE` e nel README;
- le versioni modificate devono essere indicate come tali e non possono presentarsi come l'originale.

Componenti, dati e servizi di terze parti, con le rispettive licenze, sono in `THIRD_PARTY_NOTICES.md`.
