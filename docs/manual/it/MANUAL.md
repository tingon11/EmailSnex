# EmailSnex — Manuale utente

## A cosa serve

EmailSnex serve a **valutare il rischio di un'email**. Quando ricevi un messaggio che non ti convince (la banca che chiede di confermare la password, un corriere che chiede un piccolo pagamento, una fattura inattesa in allegato), EmailSnex ti aiuta a capire, prima di cliccare o rispondere, se è phishing, una truffa o un messaggio legittimo.

Gli dai il file dell'email e ottieni:

- un **livello di rischio da 0 a 5**, da «nessun segnale» a «pericolosa» (vedi [La scala di pericolosità](#5-la-scala-di-pericolosità));
- i **motivi** del giudizio, cioè gli indicatori trovati, ognuno spiegato;
- le **prove**: da dove è partita l'email, chi l'ha spedita davvero, dove portano i link, cosa contengono gli allegati;
- un **report** HTML e PDF da conservare o da mandare a chi si occupa della sicurezza.

È pensato sia per chi non è esperto e vuole una risposta chiara, sia per chi analizza email per lavoro.

EmailSnex analizza un'email sospetta e ti dice quanto è pericolosa e perché. Ricostruisce il percorso fra i server, controlla l'autenticazione (SPF, DKIM, DMARC, ARC), esamina link e allegati e mette tutto su una mappa e su un grafo. Lavora in **sola lettura**: il file non viene modificato, i link non vengono aperti e gli allegati non vengono mai eseguiti.

I numeri arancioni sulle immagini corrispondono agli elenchi numerati del testo.

## Indice

1. [Prima di iniziare](#1-prima-di-iniziare)
2. [Primo avvio: lingua e termini d'uso](#2-primo-avvio-lingua-e-termini-duso)
3. [La finestra principale](#3-la-finestra-principale)
4. [Aprire un'email](#4-aprire-unemail)
5. [La scala di pericolosità](#5-la-scala-di-pericolosità)
6. [Riepilogo](#6-riepilogo)
7. [Indicatori](#7-indicatori)
8. [Percorso](#8-percorso)
9. [Mappa](#9-mappa)
10. [Grafo](#10-grafo)
11. [Autenticazione](#11-autenticazione)
12. [Header](#12-header)
13. [Link](#13-link)
14. [Allegati](#14-allegati)
15. [Approfondimento](#15-approfondimento)
16. [Servizi esterni](#16-servizi-esterni)
17. [DNS](#17-dns)
18. [Config](#18-config)
19. [Report ed export](#19-report-ed-export)
20. [Confrontare più email](#20-confrontare-più-email)
21. [Il manuale](#21-il-manuale)
22. [Informazioni e licenze](#22-informazioni-e-licenze)
23. [Consigli e problemi frequenti](#23-consigli-e-problemi-frequenti)

---

## 1. Prima di iniziare

EmailSnex funziona su Windows 10 e 11 e non installa niente nel sistema.

Formati che puoi aprire:

- `.eml` (il formato standard, salvabile da quasi tutti i programmi di posta);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (archivio con più messaggi: scegli quale analizzare);
- `.zip` con dentro un'email;
- `.txt` con i soli header.

Per un'analisi completa usa il **file originale**: un'email inoltrata perde gli header di chi l'ha spedita e mostra solo il tuo server.

Con gli interruttori spenti l'analisi è **completamente offline**: nessuna richiesta esce dal PC. Le funzioni online (DNS e servizi esterni) partono solo se le attivi tu.

## 2. Primo avvio: lingua e termini d'uso

Alla prima apertura compare una finestra che non si può chiudere né spostare dietro alle altre.

![Scelta della lingua](01-language.png)

1. **Scegli la lingua** tra italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά e Shqip. Si può cambiare più tardi in Config.

![Termini d'uso](02-terms.png)

1. **Leggi i termini d'uso** nella lingua scelta.
2. **Accetto** si attiva solo dopo aver fatto scorrere il testo fino in fondo.
3. **Rifiuto** chiude il programma.

L'accettazione viene salvata: la finestra ricompare solo se i termini cambiano versione. I termini si rileggono da Config e da [Informazioni e licenze](#22-informazioni-e-licenze).

## 3. La finestra principale

![Finestra principale](03-main.png)

1. **Apri email…** (Ctrl+O) sceglie il file da analizzare. Vedi [Aprire un'email](#4-aprire-unemail).
2. **Incolla header…** analizza gli header copiati dal programma di posta, senza file.
3. **Rianalizza** (F5) ripete l'analisi dello stesso file, per esempio dopo aver acceso le query DNS.
4. **Confronta email…** cerca gli elementi in comune fra più email. Vedi [Confrontare più email](#20-confrontare-più-email).
5. **Interroga servizi** manda domini, IP, URL e hash ai servizi esterni (mai il contenuto dell'email). Sotto c'è scritto quali servizi sono attivi. Vedi [Servizi esterni](#16-servizi-esterni).
6. **Dati**: **Crea report**, **Esporta JSON**, **Esporta IOC (STIX · MISP)**, **Salva allegati…** e **Apri cartella degli export**. Vedi [Report ed export](#19-report-ed-export).
7. **Opzioni**: **Query DNS (online)** verifica davvero SPF, DKIM e DMARC e cerca i nomi dei server; **Servizi esterni automatici** interroga i servizi a ogni email aperta.
8. **Stato**: il risultato di SPF, DKIM, DMARC, ARC e la pericolosità, sempre visibili.
9. Il nome dell'email aperta. Il pulsante 📂 apre un altro file.
10. **Manuale** (F1) apre questo manuale.
11. **OFFLINE** oppure **ONLINE · DNS**, e il verdetto con i punti.
12. Le schede in alto riassumono l'email: **Pericolosità**, **SPF · DKIM · DMARC**, **Passaggi** (server attraversati), **Tempo di consegna**, **Indicatori** e **Link · allegati**.
13. Le schede dell'analisi: Config, Riepilogo, Indicatori, Percorso, Mappa, Grafo, Autenticazione, Header, Link, Allegati, Approfondimento, Servizi e DNS. Il numero accanto al nome dice quanti elementi contiene.
14. **Dettagli**: tutto quello che si sa della riga selezionata in una tabella, del punto sulla mappa o del nodo del grafo.
15. **Log**: cosa ha fatto il programma, passo per passo, con gli errori in rosso.
16. La barra in basso mostra l'ultimo messaggio. A destra ci sono le scorciatoie da tastiera e il collegamento **Informazioni e licenze**.

Ogni nuova email o confronto svuota tutte le schermate dei dati precedenti.

## 4. Aprire un'email

- **Apri email…** (Ctrl+O): scegli un file `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` o `.txt`. Con un `.mbox` compare l'elenco dei messaggi; il pulsante **Altro messaggio dell'mbox** permette poi di sceglierne un altro.
- Puoi anche aprire un file trascinandolo sull'icona di EmailSnex.
- **Incolla header…** apre una finestra in cui incollare gli header (o il messaggio intero):

![Incolla header](18-paste.png)

1. Dove trovare gli header: in Gmail ⋮ → **Mostra originale**; in Outlook **File → Proprietà → Intestazioni Internet**; in Outlook web ⋯ → **Visualizza → Visualizza dettagli messaggio**.
2. Incolla qui il testo.
3. **Analizza** avvia l'analisi.
4. **Annulla** chiude la finestra.

Senza il corpo del messaggio mancano link e allegati: percorso, autenticazione e header vengono analizzati lo stesso.

## 5. La scala di pericolosità

Ogni indicatore trovato vale dei punti. La somma dà il livello da 0 a 5:

| Livello | Punti | Significato |
|---|---|---|
| 0 | 0 | nessun segnale |
| 1 | 1–2 | qualche dettaglio insolito |
| 2 | 3–4 | da guardare con attenzione |
| 3 | 5–7 | sospetta |
| 4 | 8–11 | molto sospetta |
| 5 | 12 o più | pericolosa |

SPF, DKIM e DMARC validi dicono solo che l'email è stata spedita davvero dal dominio mittente, non che quel dominio sia affidabile. Molti phishing usano domini comprati da pochi giorni e autenticati correttamente: per questo contano anche l'età dei domini, i nomi che imitano marchi noti, i link e gli allegati.

Un punteggio basso non garantisce che l'email sia sicura.

## 6. Riepilogo

![Riepilogo](04-summary.png)

1. **Il verdetto**: livello, punti e numero di indicatori. Sotto ci sono gli indicatori più gravi.
2. **La scala** usata per il livello, con il livello di questa email evidenziato.
3. **Mittente e destinatari**: oggetto, mittente (Da), destinatari, Rispondi a, Return-Path, data, Message-ID e programma usato per spedire.
4. I valori in arancione sono **sospetti**: qui le risposte andrebbero a un indirizzo Gmail diverso dal mittente.
5. **Autenticazione**: il riassunto di SPF, DKIM, DMARC e ARC. Più in basso ci sono il **percorso** fra i server e il **contenuto** (testo, HTML, link, allegati).

In fondo al riepilogo, nella parte **File**, ci sono nome, formato, dimensione e percorso del file e i suoi **hash MD5, SHA-1 e SHA-256**. Sono calcolati sul file così com'è sul disco, prima di qualsiasi elaborazione, e servono come **catena di custodia**: chiunque ricalcoli l'hash dello stesso file (per esempio con `certutil -hashfile file.eml SHA256` su Windows) deve ottenere lo stesso valore, quindi si può dimostrare che il file analizzato è proprio quello ricevuto e che non è stato modificato. Per i file .msg, .mbox e .zip c'è anche lo **SHA-256 del messaggio** effettivamente analizzato, estratto dal file.

## 7. Indicatori

![Indicatori](05-indicators.png)

1. **Punti**: quanto pesa l'indicatore sulla pericolosità.
2. **Categoria**: Identità, Percorso, Autenticazione, Contenuto, Allegati o Servizi esterni.
3. **Indicatore**: cosa è stato trovato, scritto in modo semplice.
4. **Dettaglio**: la prova (l'header, il link, l'hash…).
5. **Dettagli**: seleziona una riga per leggere la spiegazione completa.

Gli indicatori sono ordinati dal più grave. Il colore della riga segue la scala di pericolosità.

## 8. Percorso

![Percorso](06-route.png)

1. **#**: l'ordine dei passaggi, dal mittente al destinatario.
2. **IP** del server che ha consegnato l'email al passaggio successivo.
3. **Posizione** e **Org / ASN**: città, paese e organizzazione che gestisce l'IP.
4. **Ritardo** rispetto al passaggio precedente. Un ritardo negativo significa un orologio sbagliato o un header falso.
5. **Dettagli** del passaggio selezionato: nome dichiarato (HELO), reverse DNS, reputazione dell'IP, protocollo, cifratura TLS e il testo originale dell'header `Received`.

Un doppio clic su una riga apre la mappa. Il percorso si legge dal basso verso l'alto negli header: EmailSnex lo mette già in ordine.

## 9. Mappa

![Mappa](07-map.png)

1. **La legenda**: server del percorso, destinatario, IP dei link e altri IP trovati negli header, con i colori della scala di pericolosità.
2. **Il percorso dell'email** è la linea arancione. Il pulsante in alto con il dominio del mittente la nasconde e la rimostra.
3. **⧉** stacca la mappa in una finestra separata (utile con due schermi). **Riaggancia** la rimette al suo posto.
4. **◐** colora i paesi attraversati.
5. **Un server**: il numero è il passaggio, il colore la pericolosità. Clic sul punto = dettagli.
6. **Dettagli** del punto selezionato.

Gli altri pulsanti: **+** e **−** ingrandiscono e rimpiccioliscono, **⌖** inquadra il percorso, **⌂** torna alla vista iniziale, **◯** mostra il mondo intero. Si trascina con il mouse e si ingrandisce con la rotella.

Per vedere città e organizzazioni serve il database DB-IP (vedi [Config](#18-config)); la mappa dettagliata con coste, fiumi e nomi delle città si scarica sempre da Config.

## 10. Grafo

![Grafo](08-graph.png)

1. **La legenda**: l'email al centro, il percorso dei server in arancione, in rosso gli elementi sospetti. Doppio clic su un nodo = apri o chiudi i suoi collegamenti.
2. **I pulsanti**: ⧉ stacca il grafo in una finestra, **+** e **−** zoom, ⌂ adatta la vista, ⟳ ricalcola la disposizione.
3. **Layout**: **Organico**, **Circolare**, **Gerarchico** (predefinito) e **Griglia**. **Riduci incroci** riordina i nodi per incrociare meno linee.
4. **Dettagli** del nodo selezionato.

Il grafo collega l'email ai server, ai domini (mittente, Rispondi a, Return-Path), ai link e agli allegati: si vede subito cosa hanno in comune e dove punta ogni cosa.

## 11. Autenticazione

![Autenticazione](09-auth.png)

1. **SPF**: il server che ha consegnato l'email era autorizzato dal dominio della busta (Return-Path)?
2. **DKIM**: le firme crittografiche del dominio, con l'algoritmo, gli header firmati e la verifica della firma.
3. **DMARC**: cosa chiede di fare il dominio del mittente visibile (From) quando SPF e DKIM non vanno, e se i domini sono allineati.
4. **ARC**: la catena di autenticazione dei server di inoltro (mailing list, inoltri automatici).

Più in basso ci sono i **verdetti scritti dai server di passaggio** (Authentication-Results). In modalità offline SPF, DKIM e DMARC non vengono verificati davvero: attiva **Query DNS (online)** e premi F5.

## 12. Header

![Header](10-headers.png)

1. **Nome** dell'header. In colore quelli importanti per l'analisi.
2. **Valore**, già decodificato (anche gli oggetti con accenti ed emoji).
3. **Filtra header** mostra solo gli header che contengono il testo scritto.
4. **Sorgente completa** apre il messaggio originale così com'è.
5. **Dettagli** dell'header selezionato, a tutta lunghezza.

## 13. Link

![Link](11-links.png)

1. **URL** di destinazione. I link dietro a redirect e tracker vengono "srotolati" per mostrare dove portano davvero.
2. **Testo visibile**: quello che legge chi riceve l'email. Se mostra un indirizzo diverso dall'URL vero, è un segnale forte di phishing.
3. **Note**: link non cifrati, IP al posto del nome, domini che imitano marchi, URL accorciati…
4. **Copia**, **VirusTotal ↗** e **urlscan ↗** copiano il link o aprono la sua pagina sul servizio. Il link stesso non viene mai aperto.
5. **Dettagli** del link selezionato.

## 14. Allegati

![Allegati](12-attachments.png)

1. **Nome** dichiarato dall'email.
2. **Tipo reale**, letto dal contenuto del file: un `.pdf.exe` viene riconosciuto come programma Windows.
3. **SHA-256**: l'impronta del file, da cercare nei servizi antivirus.
4. **MalwareBazaar ↗** e **VirusTotal ↗** cercano l'impronta sul servizio (il file non viene inviato).
5. **Salva…** salva l'allegato selezionato. Gli allegati pericolosi ricevono un'estensione disinnescata (`_`), così non partono con un doppio clic.
6. **Dettagli**: dimensione, tipo dichiarato e reale, hash MD5, SHA-1 e SHA-256.

## 15. Approfondimento

![Approfondimento](13-deep.png)

1. **Allegati in profondità**: macro di Office, JavaScript e azioni nei PDF, codici QR nelle immagini e nei PDF, archivi annidati e protetti da password.
2. **Firme DKIM e catena ARC**: chi ha firmato, cosa, con quale chiave e se la firma è scaduta.
3. **Cronologia**: tutte le date dell'email in ordine, con fuso orario e ritardi. Date nel futuro o all'indietro indicano header falsi.
4. **Età dei domini e certificati**: quando sono stati registrati i domini e quanti giorni prima dell'invio (servono i servizi esterni). Un dominio di pochi giorni è un segnale forte.

Più in basso: **domini e mittenti che imitano** marchi noti o i domini da proteggere (lettere scambiate, caratteri di altri alfabeti), link nascosti nell'HTML, moduli che inviano dati, reti e hosting usati, la struttura del messaggio (header falsificati, MIME malformato) e il programma usato per spedire.

## 16. Servizi esterni

**Interroga servizi** (o **Interroga ora** nella scheda) chiede informazioni su domini, IP, URL e hash dell'email. Ai servizi vengono inviati **solo questi indicatori, mai il contenuto dell'email**.

![Servizi esterni](14-intel.png)

1. **Indicatore**: dominio, IP, URL o hash.
2. **Servizio**: RDAP (età del dominio), DNSBL (liste nere), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Esito**: malevolo, sospetto, pulito o sconosciuto.
4. **Risultato**: il riassunto della risposta. Doppio clic = apre la pagina del servizio.
5. **Interroga ora** ripete l'interrogazione.

Senza chiavi funzionano solo i servizi gratuiti senza registrazione (RDAP, DNSBL, urlscan, OTX). Le chiavi API gratuite si inseriscono in [Config](#18-config). I risultati aggiungono indicatori e possono alzare la pericolosità.

## 17. DNS

![DNS](15-dns.png)

1. **DNS dei domini**: i record SPF, DMARC, MX e gli IP dei domini dell'email e dei link, e l'elenco delle query eseguite.
2. Le query partono solo con **Query DNS (online)** acceso. Il server DNS e il timeout si scelgono in Config.

## 18. Config

![Config](16-config.png)

1. **Database città e ASN degli IP · DB-IP Lite**: senza, la mappa resta vuota. **Scarica / aggiorna** lo scarica (circa 70 MB, gratuito), **Scegli file .mmdb…** usa un file che hai già.
2. **Mappa vettoriale · livello città**: **Scarica mappa** installa coste, confini, fiumi e nomi delle città.
3. **Mappa scura** cambia i colori della mappa.
4. **Liste di reputazione**: nodi Tor, tracker, malware, range cloud e Public Suffix List. **Scarica / aggiorna liste** le aggiorna.
5. **DNS e rete**: server DNS, timeout, posizione da ip-api.com se manca il database, servizi senza chiave e i **domini da proteggere** (i tuoi domini: EmailSnex segnala chi li imita). **Salva** conferma.

Ogni download parte solo quando premi il pulsante e si ferma con **Interrompi**. **Apri cartella dati** e **Cartella export** aprono le cartelle.

![Config, seconda parte](17-config-2.png)

1. **Servizi esterni · chiavi API**: **Registrati ↗** apre la pagina per creare l'account gratuito, **Chiave API ↗** quella dove copiare la chiave.
2. **Salva chiavi** le salva in `config.json`. Non condividere quel file.
3. **Lingua · Language**: la lingua dell'interfaccia.
4. **Termini d'uso** li mostra di nuovo.
5. **Controlla aggiornamenti** verifica, solo quando lo premi, se c'è una versione nuova. Non scarica niente.

## 19. Report ed export

Tutti i file vanno nella cartella degli export, con il nome dell'email e la data.

- **Crea report** crea il report dell'email aperta in due file con lo stesso nome, HTML e PDF, e apre la cartella dei report. Il PDF viene stampato con Edge o Chrome; se manca il browser resta solo l'HTML.
- **Esporta JSON**: tutti i dati dell'analisi, da usare con altri programmi.
- **Esporta IOC (STIX · MISP)**: gli indicatori (domini, IP, URL, hash, indirizzi) nei formati standard STIX 2.1 e MISP, da importare in una piattaforma di threat intelligence.
- **Salva allegati…**: salva tutti gli allegati in una cartella; quelli pericolosi ricevono un'estensione disinnescata (`_`).
- **Apri cartella degli export** apre la cartella.

Gli hash del file dell'email (MD5, SHA-1, SHA-256) sono scritti anche nel report HTML e PDF (riga **Hash del file**), nel JSON (sezione `file`) e negli IOC STIX e MISP, come oggetto *file* con il nome dell'email: così il report resta legato al file originale.

## 20. Confrontare più email

**Confronta email…** chiede di scegliere almeno due email (o un file `.mbox`). EmailSnex le analizza tutte e cerca quello che hanno in comune.

![Confronto](19-compare.png)

1. **Le email** confrontate, numerate, con livello, oggetto e mittente.
2. **Gruppi**: le email che probabilmente appartengono alla stessa campagna.
3. **Elementi in comune**: mittenti, server, IP, link, allegati, testo quasi identico, moduli, ordine degli header, header falsificati… con i numeri delle email che li condividono.
4. **Report HTML** apre il report del confronto, salvato nella cartella degli export.
5. **Esporta MISP** ed **Esporta STIX** esportano gli indicatori di tutte le email.

## 21. Il manuale

**Manuale** in alto (o F1) apre questa finestra.

![Manuale](21-manual.png)

1. **Cerca nel manuale** (Ctrl+F): Invio va al risultato successivo, Maiusc+Invio al precedente; ▼ e ▲ fanno lo stesso.
2. **Indice**: clic su un capitolo per raggiungerlo.
3. I risultati della ricerca sono evidenziati; quello corrente è in giallo.

Un clic su un'immagine la apre a grandezza piena. Esc svuota la ricerca e, premuto di nuovo, chiude la finestra.

## 22. Informazioni e licenze

Si apre dal collegamento **Informazioni e licenze** in basso a destra.

![Informazioni e licenze](20-about.png)

Mostra versione, autore e licenza (GNU GPL v3), i dati e i componenti di terze parti con le loro licenze, i **Termini d'uso** e il testo completo delle licenze.

La licenza è la GPL v3 con un **termine aggiuntivo di attribuzione** (sezione 7 della GPLv3): chi ridistribuisce EmailSnex, modificato o no, deve conservare il nome dell'autore e le note di copyright, e le versioni modificate vanno indicate come tali. Il pulsante **NOTICE** mostra il testo completo di questi termini, **Tutte le licenze** apre l'elenco di librerie, dati e servizi di terze parti.

## 23. Consigli e problemi frequenti

- **Usa il file originale.** Un'email inoltrata perde gli header di chi l'ha spedita.
- **Gli header scritti dal mittente si possono inventare.** Sono affidabili solo i `Received` aggiunti dai server di arrivo, in cima al messaggio.
- **La mappa è vuota.** Manca il database delle città: scaricalo in Config.
- **SPF, DKIM e DMARC risultano "—".** Sei offline: accendi **Query DNS (online)** e premi F5.
- **Alcuni server non hanno IP.** Il messaggio in Dettagli spiega perché: il server non ha scritto il suo indirizzo, ha usato un nome interno della rete del provider, oppure il nome non esiste nel DNS pubblico.
- **Il PDF non viene creato.** Serve Edge o Chrome installato: resta comunque il report HTML, che si può stampare in PDF dal browser.
- **Un punteggio basso non garantisce niente.** Diffida sempre di link, allegati e richieste insolite, soprattutto di denaro o di password.
