# EmailSnex — termini d'uso ed esclusione di responsabilità.  Copyright (C) 2026 Andrea Cumini <andrea@osintinfo.net>
# SPDX-License-Identifier: GPL-3.0-or-later  (additional attribution terms under section 7: see NOTICE)
"""Termini d'uso e disclaimer completo di EmailSnex, in 9 lingue (le stesse di PCSnex).

Vengono mostrati all'avvio, dopo la scelta della lingua (gui/welcome.py); l'accettazione viene salvata in
config.json con la versione del testo (TERMS_VERSION) e la data: se la versione cambia, vengono richiesti di nuovo.
Lo stesso testo si rilegge da "Informazioni e licenze" e si esporta in TERMS.md:
python -m mailsnex.terms > TERMS.md

    text(lang)   -> testo completo nella lingua (it se manca)
"""
from __future__ import annotations

TERMS_VERSION = "1.0"            # da aumentare quando il testo cambia in modo sostanziale
TERMS_DATE = "2026-12-09"

_IT = """\
TERMINI D'USO ED ESCLUSIONE DI RESPONSABILITÀ — EmailSnex
Versione {v} del {d}

Leggi con attenzione. Premendo "Accetto" dichiari di aver letto, compreso e accettato integralmente questi termini. Se non li accetti, premi "Rifiuto": il programma si chiude e non puoi usarlo.

1. CHE COS'È EMAILSNEX
EmailSnex è un programma di analisi forense delle email. Apre i file che scegli tu (.eml, .msg, .emlx, .mbox, .zip) o gli header che incolli e ne ricava il percorso fra i server, l'autenticazione (SPF, DKIM, DMARC, ARC), le informazioni DNS, la posizione e l'organizzazione degli indirizzi IP, i link e gli allegati, gli indicatori di falso o di pericolo, una mappa, un grafo e dei report HTML, PDF e JSON. Non apre i link e non esegue gli allegati. Durante l'analisi esegue query DNS e, se lo chiedi o lo attivi, interroga servizi di terze parti (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo e simili) tramite le chiavi API che inserisci tu.

2. USO CONSENTITO E RESPONSABILITÀ DELL'UTENTE
Il software è destinato esclusivamente all'analisi e alla sicurezza di messaggi che hai il diritto di trattare: email tue, della tua organizzazione con il suo permesso, o ricevute nell'ambito di un incarico legittimo. Le email e i loro allegati contengono dati personali di mittenti, destinatari e terzi: sei l'unico responsabile di (a) verificare che il trattamento sia lecito nel tuo paese, anche in materia di protezione dei dati personali e segretezza della corrispondenza; (b) custodire correttamente i messaggi, gli allegati salvati, i report e le esportazioni; (c) non usare i risultati per molestare, diffamare o accusare qualcuno senza ulteriori verifiche. È vietato usare il software per scopi illeciti. Gli allegati e i link analizzati possono essere dannosi: aprirli o visitarli è a tuo esclusivo rischio. L'autore non controlla e non può controllare l'uso che ne fai.

3. NESSUNA GARANZIA ("AS IS")
NEI LIMITI MASSIMI CONSENTITI DALLA LEGGE APPLICABILE, IL PROGRAMMA È FORNITO "COSÌ COM'È" E "COME DISPONIBILE", SENZA GARANZIA DI ALCUN TIPO, ESPRESSA O IMPLICITA, INCLUSE, A TITOLO ESEMPLIFICATIVO E NON ESAUSTIVO, LE GARANZIE IMPLICITE DI COMMERCIABILITÀ, IDONEITÀ A UNO SCOPO PARTICOLARE, NON VIOLAZIONE DI DIRITTI DI TERZI, ACCURATEZZA, DISPONIBILITÀ E ASSENZA DI ERRORI. L'INTERO RISCHIO RELATIVO ALLA QUALITÀ E ALLE PRESTAZIONI DEL SOFTWARE È A TUO CARICO. SE IL SOFTWARE RISULTA DIFETTOSO, TI ASSUMI IL COSTO DI OGNI ASSISTENZA, RIPARAZIONE O CORREZIONE. In particolare non si garantisce che: il livello di pericolosità, gli indicatori, i verdetti SPF/DKIM/DMARC/ARC, le geolocalizzazioni, i nomi delle organizzazioni (ASN), le risoluzioni DNS e i risultati dei servizi esterni siano corretti, completi, aggiornati o adatti a prendere decisioni; un'email indicata come pulita sia davvero innocua né che una indicata come pericolosa sia davvero falsa; il percorso ricostruito dagli header, che il mittente può falsificare in parte, corrisponda al percorso reale; il software sia privo di vulnerabilità.

4. ESCLUSIONE DI RESPONSABILITÀ
IN NESSUN CASO, SALVO QUANTO IMPOSTO INDEROGABILMENTE DALLA LEGGE, L'AUTORE, I COLLABORATORI O I DISTRIBUTORI DEL SOFTWARE POTRANNO ESSERE RITENUTI RESPONSABILI VERSO DI TE O VERSO TERZI PER QUALSIASI DANNO DIRETTO, INDIRETTO, INCIDENTALE, SPECIALE, ESEMPLARE, PUNITIVO O CONSEQUENZIALE (INCLUSI, SENZA LIMITAZIONE, PERDITA O CORRUZIONE DI DATI, PERDITA DI PROFITTI, DI AVVIAMENTO O DI OPPORTUNITÀ, INTERRUZIONE DI ATTIVITÀ, GUASTI O MALFUNZIONAMENTI DEL PC, PERDITA DI CONNETTIVITÀ, COSTI DI SERVIZI SOSTITUTIVI, SANZIONI, PRETESE DI TERZI) DERIVANTI DALL'USO O DALL'IMPOSSIBILITÀ DI USARE IL SOFTWARE, DA DECISIONI PRESE SULLA BASE DELLE SUE INDICAZIONI, DALL'USO DI DATI E LISTE SCARICATI DAL PROGRAMMA O DALL'INVIO DI DATI A SERVIZI ESTERNI, ANCHE SE AVVISATI DELLA POSSIBILITÀ DI TALI DANNI E QUALUNQUE SIA IL TITOLO DELLA PRETESA (CONTRATTO, ILLECITO, RESPONSABILITÀ OGGETTIVA O ALTRO). Nei paesi che non ammettono l'esclusione totale, la responsabilità è limitata nella misura massima consentita.

5. DATI, PRIVACY E SERVIZI DI TERZE PARTI
Il software funziona in locale e non invia dati all'autore. Le email, gli allegati e i report restano sul PC, nelle cartelle che scegli tu. Durante l'analisi le query DNS rivelano ai server DNS i domini e gli IP contenuti nel messaggio. Le funzioni opzionali che interrogano servizi esterni (database DB-IP, liste di reputazione, mappe, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) trasmettono a quei servizi indirizzi IP, nomi di dominio, URL o impronte degli allegati (non il testo del messaggio), e sono soggette ai termini e alle informative sulla privacy di ciascun servizio, che accetti usandole. Alcuni servizi (per esempio urlscan) possono rendere pubblici gli URL inviati. L'autore non è responsabile per la condotta di tali servizi, per i loro costi, limiti o interruzioni, né per l'esattezza dei dati che restituiscono.

6. LICENZE E COMPONENTI DI TERZE PARTI
Il software è distribuito sotto licenza GNU GPL v3 o successiva (file LICENSE); le attribuzioni obbligatorie e le licenze delle componenti e dei dati di terze parti (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow e altri) sono in NOTICE e THIRD_PARTY_NOTICES.md. Sei tenuto a rispettarle, in particolare il divieto di ridistribuire i database e le liste scaricati. Questi termini si aggiungono alla GPL e non ne limitano i diritti di copia, modifica e ridistribuzione del codice; le clausole 3 e 4 riproducono e integrano le sezioni 15 e 16 della GPL v3.

7. MODIFICHE, LEGGE APPLICABILE E CLAUSOLE FINALI
Questi termini possono essere aggiornati nelle versioni successive del software; alla prima apertura di una versione con termini nuovi ti verranno riproposti. Se una clausola fosse invalida, le altre restano efficaci. Salvo norme inderogabili a tua tutela, si applica la legge italiana. Il software non è destinato a minori né a usi in cui un malfunzionamento potrebbe causare danni a persone o cose.

Premendo "Accetto" confermi di avere letto e accettato tutti i punti precedenti, di usare EmailSnex solo su messaggi che hai il diritto di analizzare, e di assumerti ogni responsabilità per l'uso che ne fai e per le decisioni che prendi sulla base dei suoi risultati.
"""

_EN = """\
TERMS OF USE AND DISCLAIMER OF LIABILITY — EmailSnex
Version {v} of {d}

Please read carefully. By pressing "I accept" you declare that you have read, understood and fully accepted these terms. If you do not accept them, press "I decline": the program closes and you may not use it.

1. WHAT EMAILSNEX IS
EmailSnex is a forensic email-analysis program. It opens the files you choose (.eml, .msg, .emlx, .mbox, .zip) or the headers you paste and derives from them the route through the servers, the authentication (SPF, DKIM, DMARC, ARC), DNS information, the location and organisation of IP addresses, links and attachments, indicators of forgery or danger, a map, a graph and HTML, PDF and JSON reports. It does not open links and does not run attachments. During the analysis it performs DNS queries and, if you ask for it or enable it, queries third-party services (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo and similar) through API keys that you provide.

2. PERMITTED USE AND USER RESPONSIBILITY
The software is intended solely for the analysis and security of messages you are entitled to process: your own emails, those of your organisation with its permission, or messages received in the course of a legitimate assignment. Emails and their attachments contain personal data of senders, recipients and third parties: you alone are responsible for (a) verifying that the processing is lawful in your country, including personal-data protection and secrecy of correspondence; (b) safeguarding the messages, saved attachments, reports and exports; (c) not using the results to harass, defame or accuse anyone without further verification. Using the software for any unlawful purpose is forbidden. The analysed attachments and links may be harmful: opening or visiting them is entirely at your own risk. The author does not and cannot control how you use it.

3. NO WARRANTY ("AS IS")
TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE PROGRAM IS PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, ACCURACY, AVAILABILITY AND FREEDOM FROM ERRORS. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE SOFTWARE IS WITH YOU. SHOULD THE SOFTWARE PROVE DEFECTIVE, YOU ASSUME THE COST OF ALL NECESSARY SERVICING, REPAIR OR CORRECTION. In particular there is no guarantee that: the danger level, indicators, SPF/DKIM/DMARC/ARC verdicts, geolocations, organisation names (ASN), DNS resolutions and external-service results are correct, complete, up to date or suitable for taking decisions; an email reported as clean is really harmless or one reported as dangerous is really forged; the route reconstructed from the headers, which the sender can partly forge, matches the real route; the software is free of vulnerabilities.

4. LIMITATION OF LIABILITY
IN NO EVENT, EXCEPT WHERE MANDATORY LAW PROVIDES OTHERWISE, SHALL THE AUTHOR, CONTRIBUTORS OR DISTRIBUTORS OF THE SOFTWARE BE LIABLE TO YOU OR TO ANY THIRD PARTY FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, PUNITIVE OR CONSEQUENTIAL DAMAGES (INCLUDING, WITHOUT LIMITATION, LOSS OR CORRUPTION OF DATA, LOSS OF PROFITS, GOODWILL OR OPPORTUNITIES, BUSINESS INTERRUPTION, FAILURE OR MALFUNCTION OF THE PC, LOSS OF CONNECTIVITY, COST OF SUBSTITUTE SERVICES, FINES, THIRD-PARTY CLAIMS) ARISING OUT OF THE USE OR INABILITY TO USE THE SOFTWARE, DECISIONS TAKEN ON THE BASIS OF ITS OUTPUT, THE USE OF DATA AND LISTS DOWNLOADED BY THE PROGRAM OR THE SENDING OF DATA TO EXTERNAL SERVICES, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES AND WHATEVER THE LEGAL THEORY (CONTRACT, TORT, STRICT LIABILITY OR OTHERWISE). In jurisdictions that do not allow a total exclusion, liability is limited to the maximum extent permitted.

5. DATA, PRIVACY AND THIRD-PARTY SERVICES
The software runs locally and sends no data to the author. Emails, attachments and reports stay on the PC, in the folders you choose. During the analysis, DNS queries reveal to DNS servers the domains and IPs contained in the message. The optional features that query external services (DB-IP databases, reputation lists, maps, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) transmit to those services IP addresses, domain names, URLs or attachment fingerprints (not the text of the message), and are subject to each service's terms and privacy policy, which you accept by using them. Some services (for example urlscan) may make submitted URLs public. The author is not responsible for the conduct of such services, their costs, limits or outages, nor for the accuracy of the data they return.

6. LICENCES AND THIRD-PARTY COMPONENTS
The software is distributed under the GNU GPL v3 or later (file LICENSE); the mandatory attributions and the licences of third-party components and data (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow and others) are in NOTICE and THIRD_PARTY_NOTICES.md. You must comply with them, in particular the prohibition on redistributing the downloaded databases and lists. These terms are in addition to the GPL and do not limit its rights to copy, modify and redistribute the code; clauses 3 and 4 reproduce and supplement sections 15 and 16 of GPL v3.

7. CHANGES, GOVERNING LAW AND FINAL CLAUSES
These terms may be updated in later versions of the software; on first launch of a version with new terms you will be asked again. If any clause is invalid, the others remain in force. Subject to mandatory rules protecting you, Italian law applies. The software is not intended for minors nor for uses in which a malfunction could cause injury to persons or damage to property.

By pressing "I accept" you confirm that you have read and accepted all the points above, that you will use EmailSnex only on messages you are entitled to analyse, and that you take full responsibility for how you use it and for the decisions you take on the basis of its results.
"""

_DE = """\
NUTZUNGSBEDINGUNGEN UND HAFTUNGSAUSSCHLUSS — EmailSnex
Version {v} vom {d}

Bitte sorgfältig lesen. Mit "Ich akzeptiere" erklären Sie, diese Bedingungen gelesen, verstanden und vollständig akzeptiert zu haben. Wenn Sie sie nicht akzeptieren, drücken Sie "Ich lehne ab": das Programm wird beendet und Sie dürfen es nicht verwenden.

1. WAS EMAILSNEX IST
EmailSnex ist ein Programm zur forensischen Analyse von E-Mails. Es öffnet die von Ihnen gewählten Dateien (.eml, .msg, .emlx, .mbox, .zip) oder die eingefügten Header und ermittelt daraus den Weg über die Server, die Authentifizierung (SPF, DKIM, DMARC, ARC), DNS-Informationen, Standort und Organisation der IP-Adressen, Links und Anhänge, Hinweise auf Fälschung oder Gefahr, eine Karte, einen Graphen sowie HTML-, PDF- und JSON-Berichte. Es öffnet keine Links und führt keine Anhänge aus. Während der Analyse stellt es DNS-Anfragen und fragt, wenn Sie es wünschen oder aktivieren, Dienste Dritter ab (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo u. ä.) über die von Ihnen eingegebenen API-Schlüssel.

2. ZULÄSSIGE NUTZUNG UND VERANTWORTUNG DES NUTZERS
Die Software ist ausschließlich für die Analyse und Sicherheit von Nachrichten bestimmt, die Sie verarbeiten dürfen: Ihre eigenen E-Mails, die Ihrer Organisation mit deren Erlaubnis oder im Rahmen eines rechtmäßigen Auftrags erhaltene Nachrichten. E-Mails und ihre Anhänge enthalten personenbezogene Daten von Absendern, Empfängern und Dritten: Sie allein sind dafür verantwortlich, (a) zu prüfen, dass die Verarbeitung in Ihrem Land rechtmäßig ist, auch in Bezug auf Datenschutz und Briefgeheimnis; (b) die Nachrichten, gespeicherten Anhänge, Berichte und Exporte sicher aufzubewahren; (c) die Ergebnisse nicht ohne weitere Prüfung zu verwenden, um jemanden zu belästigen, zu verleumden oder zu beschuldigen. Die Nutzung der Software für rechtswidrige Zwecke ist untersagt. Die analysierten Anhänge und Links können schädlich sein: Sie öffnen oder besuchen sie ausschließlich auf eigenes Risiko. Der Autor kontrolliert nicht und kann nicht kontrollieren, wie Sie die Software verwenden.

3. KEINE GEWÄHRLEISTUNG („AS IS")
SOWEIT NACH ANWENDBAREM RECHT ZULÄSSIG, WIRD DAS PROGRAMM „WIE BESEHEN" UND „WIE VERFÜGBAR" OHNE JEGLICHE AUSDRÜCKLICHE ODER STILLSCHWEIGENDE GEWÄHRLEISTUNG BEREITGESTELLT, EINSCHLIESSLICH, ABER NICHT BESCHRÄNKT AUF DIE STILLSCHWEIGENDEN GEWÄHRLEISTUNGEN DER MARKTGÄNGIGKEIT, DER EIGNUNG FÜR EINEN BESTIMMTEN ZWECK, DER NICHTVERLETZUNG VON RECHTEN DRITTER, DER GENAUIGKEIT, DER VERFÜGBARKEIT UND DER FEHLERFREIHEIT. DAS GESAMTE RISIKO HINSICHTLICH QUALITÄT UND LEISTUNG DER SOFTWARE LIEGT BEI IHNEN. SOLLTE SICH DIE SOFTWARE ALS FEHLERHAFT ERWEISEN, TRAGEN SIE DIE KOSTEN ALLER ERFORDERLICHEN WARTUNGS-, REPARATUR- ODER KORREKTURMASSNAHMEN. Insbesondere wird nicht garantiert, dass: Gefahrenstufe, Indikatoren, SPF/DKIM/DMARC/ARC-Ergebnisse, Geolokalisierungen, Organisationsnamen (ASN), DNS-Auflösungen und Ergebnisse externer Dienste korrekt, vollständig, aktuell oder für Entscheidungen geeignet sind; eine als unbedenklich eingestufte E-Mail wirklich harmlos oder eine als gefährlich eingestufte wirklich gefälscht ist; der aus den Headern rekonstruierte Weg, den der Absender teilweise fälschen kann, dem tatsächlichen Weg entspricht; die Software frei von Schwachstellen ist.

4. HAFTUNGSAUSSCHLUSS
IN KEINEM FALL, SOFERN NICHT ZWINGENDES RECHT ETWAS ANDERES VORSCHREIBT, HAFTEN DER AUTOR, MITWIRKENDE ODER VERTREIBER DER SOFTWARE IHNEN ODER DRITTEN GEGENÜBER FÜR DIREKTE, INDIREKTE, ZUFÄLLIGE, BESONDERE, EXEMPLARISCHE, STRAF- ODER FOLGESCHÄDEN (EINSCHLIESSLICH, OHNE EINSCHRÄNKUNG, DATENVERLUST ODER -BESCHÄDIGUNG, ENTGANGENER GEWINN, VERLUST VON GESCHÄFTSWERT ODER CHANCEN, BETRIEBSUNTERBRECHUNG, AUSFALL ODER FEHLFUNKTION DES PCS, VERLUST DER KONNEKTIVITÄT, KOSTEN FÜR ERSATZDIENSTE, BUSSGELDER, ANSPRÜCHE DRITTER), DIE SICH AUS DER NUTZUNG ODER DER UNMÖGLICHKEIT DER NUTZUNG DER SOFTWARE, AUS ENTSCHEIDUNGEN AUF GRUNDLAGE IHRER AUSGABEN, AUS DER NUTZUNG VOM PROGRAMM HERUNTERGELADENER DATEN UND LISTEN ODER AUS DER ÜBERMITTLUNG VON DATEN AN EXTERNE DIENSTE ERGEBEN, SELBST WENN AUF DIE MÖGLICHKEIT SOLCHER SCHÄDEN HINGEWIESEN WURDE UND UNABHÄNGIG VON DER RECHTSGRUNDLAGE (VERTRAG, UNERLAUBTE HANDLUNG, GEFÄHRDUNGSHAFTUNG ODER SONSTIGES). In Rechtsordnungen, die einen vollständigen Ausschluss nicht zulassen, ist die Haftung im größtmöglichen zulässigen Umfang beschränkt.

5. DATEN, DATENSCHUTZ UND DIENSTE DRITTER
Die Software läuft lokal und sendet keine Daten an den Autor. E-Mails, Anhänge und Berichte bleiben auf dem PC, in den von Ihnen gewählten Ordnern. Während der Analyse geben DNS-Anfragen den DNS-Servern die in der Nachricht enthaltenen Domains und IPs preis. Die optionalen Funktionen, die externe Dienste abfragen (DB-IP-Datenbanken, Reputationslisten, Karten, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL), übermitteln diesen Diensten IP-Adressen, Domainnamen, URLs oder Fingerabdrücke der Anhänge (nicht den Text der Nachricht) und unterliegen den Bedingungen und Datenschutzerklärungen des jeweiligen Dienstes, die Sie durch die Nutzung akzeptieren. Einige Dienste (z. B. urlscan) können übermittelte URLs veröffentlichen. Der Autor ist nicht verantwortlich für das Verhalten dieser Dienste, deren Kosten, Limits oder Ausfälle noch für die Richtigkeit der zurückgegebenen Daten.

6. LIZENZEN UND KOMPONENTEN DRITTER
Die Software wird unter der GNU GPL v3 oder später (Datei LICENSE) vertrieben; die Pflichtangaben und Lizenzen der Komponenten und Daten Dritter (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow und andere) stehen in NOTICE und THIRD_PARTY_NOTICES.md. Sie sind verpflichtet, diese einzuhalten, insbesondere das Verbot der Weiterverbreitung heruntergeladener Datenbanken und Listen. Diese Bedingungen ergänzen die GPL und schränken deren Rechte zum Kopieren, Ändern und Weiterverbreiten des Codes nicht ein; die Klauseln 3 und 4 geben die Abschnitte 15 und 16 der GPL v3 wieder und ergänzen sie.

7. ÄNDERUNGEN, ANWENDBARES RECHT UND SCHLUSSBESTIMMUNGEN
Diese Bedingungen können in späteren Versionen der Software aktualisiert werden; beim ersten Start einer Version mit neuen Bedingungen werden sie erneut vorgelegt. Sollte eine Klausel unwirksam sein, bleiben die übrigen wirksam. Vorbehaltlich zwingender Vorschriften zu Ihrem Schutz gilt italienisches Recht. Die Software ist nicht für Minderjährige und nicht für Anwendungen bestimmt, bei denen eine Fehlfunktion Personen- oder Sachschäden verursachen könnte.

Mit „Ich akzeptiere" bestätigen Sie, alle vorstehenden Punkte gelesen und akzeptiert zu haben, EmailSnex nur für Nachrichten zu verwenden, die Sie analysieren dürfen, und die volle Verantwortung für Ihre Nutzung und für die auf Grundlage der Ergebnisse getroffenen Entscheidungen zu übernehmen.
"""

_FR = """\
CONDITIONS D'UTILISATION ET EXCLUSION DE RESPONSABILITÉ — EmailSnex
Version {v} du {d}

Lisez attentivement. En appuyant sur « J'accepte », vous déclarez avoir lu, compris et accepté intégralement ces conditions. Si vous ne les acceptez pas, appuyez sur « Je refuse » : le programme se ferme et vous ne pouvez pas l'utiliser.

1. CE QU'EST EMAILSNEX
EmailSnex est un programme d'analyse forensique des e-mails. Il ouvre les fichiers que vous choisissez (.eml, .msg, .emlx, .mbox, .zip) ou les en-têtes que vous collez et en déduit le trajet entre les serveurs, l'authentification (SPF, DKIM, DMARC, ARC), les informations DNS, la position et l'organisation des adresses IP, les liens et les pièces jointes, les indicateurs de falsification ou de danger, une carte, un graphe et des rapports HTML, PDF et JSON. Il n'ouvre pas les liens et n'exécute pas les pièces jointes. Pendant l'analyse il effectue des requêtes DNS et, si vous le demandez ou l'activez, interroge des services tiers (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo et similaires) au moyen des clés API que vous saisissez.

2. USAGE AUTORISÉ ET RESPONSABILITÉ DE L'UTILISATEUR
Le logiciel est destiné exclusivement à l'analyse et à la sécurité de messages que vous avez le droit de traiter : vos propres e-mails, ceux de votre organisation avec son autorisation, ou des messages reçus dans le cadre d'une mission légitime. Les e-mails et leurs pièces jointes contiennent des données personnelles d'expéditeurs, de destinataires et de tiers : vous êtes seul responsable de (a) vérifier que le traitement est licite dans votre pays, y compris en matière de protection des données personnelles et de secret de la correspondance ; (b) conserver correctement les messages, les pièces jointes enregistrées, les rapports et les exports ; (c) ne pas utiliser les résultats pour harceler, diffamer ou accuser quelqu'un sans vérification supplémentaire. Toute utilisation du logiciel à des fins illicites est interdite. Les pièces jointes et les liens analysés peuvent être malveillants : les ouvrir ou les visiter se fait à vos seuls risques. L'auteur ne contrôle pas et ne peut pas contrôler l'usage que vous en faites.

3. ABSENCE DE GARANTIE (« EN L'ÉTAT »)
DANS TOUTE LA MESURE PERMISE PAR LA LOI APPLICABLE, LE PROGRAMME EST FOURNI « EN L'ÉTAT » ET « SELON DISPONIBILITÉ », SANS GARANTIE D'AUCUNE SORTE, EXPRESSE OU IMPLICITE, Y COMPRIS, SANS S'Y LIMITER, LES GARANTIES IMPLICITES DE QUALITÉ MARCHANDE, D'ADÉQUATION À UN USAGE PARTICULIER, D'ABSENCE DE CONTREFAÇON, D'EXACTITUDE, DE DISPONIBILITÉ ET D'ABSENCE D'ERREURS. L'ENSEMBLE DU RISQUE QUANT À LA QUALITÉ ET AUX PERFORMANCES DU LOGICIEL EST À VOTRE CHARGE. SI LE LOGICIEL S'AVÈRE DÉFECTUEUX, VOUS ASSUMEZ LE COÛT DE TOUTE ASSISTANCE, RÉPARATION OU CORRECTION. En particulier, il n'est pas garanti que : le niveau de danger, les indicateurs, les verdicts SPF/DKIM/DMARC/ARC, les géolocalisations, les noms d'organisations (ASN), les résolutions DNS et les résultats des services externes soient corrects, complets, à jour ou adaptés à une prise de décision ; un e-mail signalé comme sain soit réellement inoffensif ni qu'un e-mail signalé comme dangereux soit réellement falsifié ; le trajet reconstitué à partir des en-têtes, que l'expéditeur peut en partie falsifier, corresponde au trajet réel ; le logiciel soit exempt de vulnérabilités.

4. EXCLUSION DE RESPONSABILITÉ
EN AUCUN CAS, SAUF DISPOSITION LÉGALE IMPÉRATIVE CONTRAIRE, L'AUTEUR, LES CONTRIBUTEURS OU LES DISTRIBUTEURS DU LOGICIEL NE POURRONT ÊTRE TENUS RESPONSABLES ENVERS VOUS OU ENVERS DES TIERS DE TOUT DOMMAGE DIRECT, INDIRECT, ACCESSOIRE, SPÉCIAL, EXEMPLAIRE, PUNITIF OU CONSÉCUTIF (Y COMPRIS, SANS LIMITATION, LA PERTE OU LA CORRUPTION DE DONNÉES, LA PERTE DE PROFITS, DE CLIENTÈLE OU D'OPPORTUNITÉS, L'INTERRUPTION D'ACTIVITÉ, LES PANNES OU DYSFONCTIONNEMENTS DU PC, LA PERTE DE CONNECTIVITÉ, LE COÛT DE SERVICES DE REMPLACEMENT, LES SANCTIONS, LES RÉCLAMATIONS DE TIERS) RÉSULTANT DE L'UTILISATION OU DE L'IMPOSSIBILITÉ D'UTILISER LE LOGICIEL, DE DÉCISIONS PRISES SUR LA BASE DE SES INDICATIONS, DE L'UTILISATION DE DONNÉES ET DE LISTES TÉLÉCHARGÉES PAR LE PROGRAMME OU DE L'ENVOI DE DONNÉES À DES SERVICES EXTERNES, MÊME SI LA POSSIBILITÉ DE TELS DOMMAGES A ÉTÉ SIGNALÉE ET QUEL QUE SOIT LE FONDEMENT DE LA RÉCLAMATION (CONTRAT, DÉLIT, RESPONSABILITÉ SANS FAUTE OU AUTRE). Dans les pays qui n'admettent pas l'exclusion totale, la responsabilité est limitée dans toute la mesure permise.

5. DONNÉES, VIE PRIVÉE ET SERVICES TIERS
Le logiciel fonctionne en local et n'envoie aucune donnée à l'auteur. Les e-mails, les pièces jointes et les rapports restent sur le PC, dans les dossiers que vous choisissez. Pendant l'analyse, les requêtes DNS révèlent aux serveurs DNS les domaines et les IP contenus dans le message. Les fonctions facultatives qui interrogent des services externes (bases DB-IP, listes de réputation, cartes, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) transmettent à ces services des adresses IP, des noms de domaine, des URL ou des empreintes des pièces jointes (pas le texte du message), et sont soumises aux conditions et politiques de confidentialité de chaque service, que vous acceptez en les utilisant. Certains services (par exemple urlscan) peuvent rendre publiques les URL envoyées. L'auteur n'est pas responsable du comportement de ces services, de leurs coûts, limites ou interruptions, ni de l'exactitude des données qu'ils renvoient.

6. LICENCES ET COMPOSANTS TIERS
Le logiciel est distribué sous licence GNU GPL v3 ou ultérieure (fichier LICENSE) ; les attributions obligatoires et les licences des composants et données tiers (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow et autres) figurent dans NOTICE et THIRD_PARTY_NOTICES.md. Vous êtes tenu de les respecter, en particulier l'interdiction de redistribuer les bases et listes téléchargées. Ces conditions s'ajoutent à la GPL et ne limitent pas ses droits de copie, de modification et de redistribution du code ; les clauses 3 et 4 reprennent et complètent les sections 15 et 16 de la GPL v3.

7. MODIFICATIONS, LOI APPLICABLE ET CLAUSES FINALES
Ces conditions peuvent être mises à jour dans les versions ultérieures du logiciel ; à la première ouverture d'une version comportant de nouvelles conditions, elles vous seront soumises de nouveau. Si une clause est invalide, les autres restent en vigueur. Sous réserve des règles impératives vous protégeant, la loi italienne s'applique. Le logiciel n'est pas destiné aux mineurs ni aux usages dans lesquels un dysfonctionnement pourrait causer des dommages aux personnes ou aux biens.

En appuyant sur « J'accepte », vous confirmez avoir lu et accepté tous les points ci-dessus, n'utiliser EmailSnex que sur des messages que vous avez le droit d'analyser, et assumer l'entière responsabilité de l'usage que vous en faites et des décisions que vous prenez sur la base de ses résultats.
"""

_ES = """\
TÉRMINOS DE USO Y EXCLUSIÓN DE RESPONSABILIDAD — EmailSnex
Versión {v} de {d}

Lea con atención. Al pulsar «Acepto» declara haber leído, comprendido y aceptado íntegramente estos términos. Si no los acepta, pulse «Rechazo»: el programa se cierra y no puede usarlo.

1. QUÉ ES EMAILSNEX
EmailSnex es un programa de análisis forense de correos electrónicos. Abre los archivos que usted elige (.eml, .msg, .emlx, .mbox, .zip) o las cabeceras que pega y obtiene de ellos el recorrido entre los servidores, la autenticación (SPF, DKIM, DMARC, ARC), la información DNS, la ubicación y la organización de las direcciones IP, los enlaces y los adjuntos, los indicadores de falsificación o de peligro, un mapa, un grafo e informes HTML, PDF y JSON. No abre los enlaces ni ejecuta los adjuntos. Durante el análisis realiza consultas DNS y, si usted lo pide o lo activa, consulta servicios de terceros (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo y similares) mediante las claves API que usted introduce.

2. USO PERMITIDO Y RESPONSABILIDAD DEL USUARIO
El software está destinado exclusivamente al análisis y a la seguridad de mensajes que usted tiene derecho a tratar: sus propios correos, los de su organización con su permiso, o mensajes recibidos en el marco de un encargo legítimo. Los correos y sus adjuntos contienen datos personales de remitentes, destinatarios y terceros: usted es el único responsable de (a) verificar que el tratamiento es lícito en su país, también en materia de protección de datos personales y secreto de la correspondencia; (b) custodiar correctamente los mensajes, los adjuntos guardados, los informes y las exportaciones; (c) no usar los resultados para acosar, difamar o acusar a nadie sin verificaciones adicionales. Está prohibido usar el software con fines ilícitos. Los adjuntos y enlaces analizados pueden ser dañinos: abrirlos o visitarlos es bajo su exclusivo riesgo. El autor no controla ni puede controlar el uso que usted haga de él.

3. SIN GARANTÍA («TAL CUAL»)
EN LA MÁXIMA MEDIDA PERMITIDA POR LA LEY APLICABLE, EL PROGRAMA SE PROPORCIONA «TAL CUAL» Y «SEGÚN DISPONIBILIDAD», SIN GARANTÍA DE NINGÚN TIPO, EXPRESA O IMPLÍCITA, INCLUIDAS, A TÍTULO ENUNCIATIVO Y NO LIMITATIVO, LAS GARANTÍAS IMPLÍCITAS DE COMERCIABILIDAD, IDONEIDAD PARA UN FIN PARTICULAR, NO INFRACCIÓN, EXACTITUD, DISPONIBILIDAD Y AUSENCIA DE ERRORES. TODO EL RIESGO EN CUANTO A LA CALIDAD Y EL RENDIMIENTO DEL SOFTWARE CORRE POR SU CUENTA. SI EL SOFTWARE RESULTA DEFECTUOSO, USTED ASUME EL COSTE DE TODA ASISTENCIA, REPARACIÓN O CORRECCIÓN. En particular, no se garantiza que: el nivel de peligrosidad, los indicadores, los veredictos SPF/DKIM/DMARC/ARC, las geolocalizaciones, los nombres de organizaciones (ASN), las resoluciones DNS y los resultados de los servicios externos sean correctos, completos, actuales o adecuados para tomar decisiones; un correo indicado como limpio sea realmente inofensivo ni que uno indicado como peligroso sea realmente falso; el recorrido reconstruido a partir de las cabeceras, que el remitente puede falsificar en parte, corresponda al recorrido real; el software esté libre de vulnerabilidades.

4. EXCLUSIÓN DE RESPONSABILIDAD
EN NINGÚN CASO, SALVO QUE LA LEY IMPERATIVA DISPONGA OTRA COSA, EL AUTOR, LOS COLABORADORES O LOS DISTRIBUIDORES DEL SOFTWARE SERÁN RESPONSABLES ANTE USTED O ANTE TERCEROS POR DAÑOS DIRECTOS, INDIRECTOS, INCIDENTALES, ESPECIALES, EJEMPLARES, PUNITIVOS O CONSECUENTES (INCLUIDOS, SIN LIMITACIÓN, LA PÉRDIDA O CORRUPCIÓN DE DATOS, LA PÉRDIDA DE BENEFICIOS, DE CLIENTELA O DE OPORTUNIDADES, LA INTERRUPCIÓN DE LA ACTIVIDAD, LAS AVERÍAS O FALLOS DEL PC, LA PÉRDIDA DE CONECTIVIDAD, EL COSTE DE SERVICIOS SUSTITUTIVOS, LAS SANCIONES, LAS RECLAMACIONES DE TERCEROS) DERIVADOS DEL USO O DE LA IMPOSIBILIDAD DE USAR EL SOFTWARE, DE DECISIONES TOMADAS SOBRE LA BASE DE SUS INDICACIONES, DEL USO DE DATOS Y LISTAS DESCARGADOS POR EL PROGRAMA O DEL ENVÍO DE DATOS A SERVICIOS EXTERNOS, AUNQUE SE HAYA ADVERTIDO DE LA POSIBILIDAD DE TALES DAÑOS Y CUALQUIERA QUE SEA EL FUNDAMENTO DE LA RECLAMACIÓN (CONTRATO, ILÍCITO, RESPONSABILIDAD OBJETIVA U OTRO). En los países que no admiten la exclusión total, la responsabilidad se limita en la máxima medida permitida.

5. DATOS, PRIVACIDAD Y SERVICIOS DE TERCEROS
El software funciona en local y no envía datos al autor. Los correos, los adjuntos y los informes permanecen en el PC, en las carpetas que usted elige. Durante el análisis, las consultas DNS revelan a los servidores DNS los dominios y las IP contenidos en el mensaje. Las funciones opcionales que consultan servicios externos (bases DB-IP, listas de reputación, mapas, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) transmiten a esos servicios direcciones IP, nombres de dominio, URL o huellas de los adjuntos (no el texto del mensaje), y están sujetas a los términos y políticas de privacidad de cada servicio, que usted acepta al usarlas. Algunos servicios (por ejemplo urlscan) pueden hacer públicas las URL enviadas. El autor no es responsable de la conducta de dichos servicios, de sus costes, límites o interrupciones, ni de la exactitud de los datos que devuelven.

6. LICENCIAS Y COMPONENTES DE TERCEROS
El software se distribuye bajo licencia GNU GPL v3 o posterior (archivo LICENSE); las atribuciones obligatorias y las licencias de los componentes y datos de terceros (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow y otros) están en NOTICE y THIRD_PARTY_NOTICES.md. Está obligado a respetarlas, en particular la prohibición de redistribuir las bases de datos y listas descargadas. Estos términos se suman a la GPL y no limitan sus derechos de copia, modificación y redistribución del código; las cláusulas 3 y 4 reproducen y completan las secciones 15 y 16 de la GPL v3.

7. MODIFICACIONES, LEY APLICABLE Y CLÁUSULAS FINALES
Estos términos pueden actualizarse en versiones posteriores del software; en la primera apertura de una versión con términos nuevos se le volverán a presentar. Si alguna cláusula fuera inválida, las demás seguirán vigentes. Salvo normas imperativas que le protejan, se aplica la ley italiana. El software no está destinado a menores ni a usos en los que un mal funcionamiento pudiera causar daños a personas o bienes.

Al pulsar «Acepto» confirma que ha leído y aceptado todos los puntos anteriores, que usará EmailSnex solo con mensajes que tiene derecho a analizar, y que asume toda la responsabilidad por el uso que haga de él y por las decisiones que tome basándose en sus resultados.
"""

_NL = """\
GEBRUIKSVOORWAARDEN EN UITSLUITING VAN AANSPRAKELIJKHEID — EmailSnex
Versie {v} van {d}

Lees dit zorgvuldig. Door op "Ik accepteer" te drukken verklaart u deze voorwaarden te hebben gelezen, begrepen en volledig te aanvaarden. Accepteert u ze niet, druk dan op "Ik weiger": het programma sluit af en u mag het niet gebruiken.

1. WAT EMAILSNEX IS
EmailSnex is een programma voor forensische analyse van e-mails. Het opent de bestanden die u kiest (.eml, .msg, .emlx, .mbox, .zip) of de headers die u plakt en leidt daaruit de route langs de servers af, de authenticatie (SPF, DKIM, DMARC, ARC), DNS-informatie, de locatie en organisatie van IP-adressen, links en bijlagen, aanwijzingen voor vervalsing of gevaar, een kaart, een graaf en rapporten in HTML, PDF en JSON. Het opent geen links en voert geen bijlagen uit. Tijdens de analyse voert het DNS-query's uit en raadpleegt het, als u dat vraagt of inschakelt, diensten van derden (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo en dergelijke) via de API-sleutels die u invoert.

2. TOEGESTAAN GEBRUIK EN VERANTWOORDELIJKHEID VAN DE GEBRUIKER
De software is uitsluitend bedoeld voor de analyse en beveiliging van berichten die u mag verwerken: uw eigen e-mails, die van uw organisatie met haar toestemming, of berichten ontvangen in het kader van een rechtmatige opdracht. E-mails en hun bijlagen bevatten persoonsgegevens van afzenders, ontvangers en derden: u alleen bent verantwoordelijk om (a) na te gaan dat de verwerking in uw land rechtmatig is, ook op het gebied van gegevensbescherming en briefgeheim; (b) de berichten, opgeslagen bijlagen, rapporten en exports zorgvuldig te bewaren; (c) de resultaten niet zonder verdere controle te gebruiken om iemand lastig te vallen, te belasteren of te beschuldigen. Het gebruik van de software voor onrechtmatige doeleinden is verboden. De geanalyseerde bijlagen en links kunnen schadelijk zijn: ze openen of bezoeken is geheel op eigen risico. De auteur controleert niet en kan niet controleren hoe u de software gebruikt.

3. GEEN GARANTIE ("AS IS")
VOOR ZOVER TOEGESTAAN DOOR HET TOEPASSELIJK RECHT WORDT HET PROGRAMMA GELEVERD "ZOALS HET IS" EN "ZOALS BESCHIKBAAR", ZONDER ENIGE UITDRUKKELIJKE OF STILZWIJGENDE GARANTIE, MET INBEGRIP VAN, MAAR NIET BEPERKT TOT, STILZWIJGENDE GARANTIES VAN VERKOOPBAARHEID, GESCHIKTHEID VOOR EEN BEPAALD DOEL, NIET-INBREUK, NAUWKEURIGHEID, BESCHIKBAARHEID EN FOUTLOOSHEID. HET VOLLEDIGE RISICO MET BETREKKING TOT DE KWALITEIT EN PRESTATIES VAN DE SOFTWARE LIGT BIJ U. INDIEN DE SOFTWARE GEBREKKIG BLIJKT, DRAAGT U DE KOSTEN VAN ALLE NOODZAKELIJKE ONDERSTEUNING, REPARATIE OF CORRECTIE. In het bijzonder wordt niet gegarandeerd dat: het gevarenniveau, de indicatoren, de SPF/DKIM/DMARC/ARC-uitslagen, geolocaties, organisatienamen (ASN), DNS-resoluties en resultaten van externe diensten juist, volledig, actueel of geschikt zijn om beslissingen te nemen; een als schoon gemelde e-mail echt onschadelijk is of een als gevaarlijk gemelde echt vervalst is; de uit de headers gereconstrueerde route, die de afzender deels kan vervalsen, overeenkomt met de werkelijke route; de software vrij is van kwetsbaarheden.

4. UITSLUITING VAN AANSPRAKELIJKHEID
IN GEEN GEVAL, BEHOUDENS DWINGEND RECHT, ZIJN DE AUTEUR, MEDEWERKERS OF DISTRIBUTEURS VAN DE SOFTWARE JEGENS U OF DERDEN AANSPRAKELIJK VOOR ENIGE DIRECTE, INDIRECTE, INCIDENTELE, BIJZONDERE, EXEMPLARISCHE, PUNITIEVE OF GEVOLGSCHADE (WAARONDER, ZONDER BEPERKING, VERLIES OF BESCHADIGING VAN GEGEVENS, GEDERFDE WINST, VERLIES VAN GOODWILL OF KANSEN, BEDRIJFSONDERBREKING, STORING OF DEFECT VAN DE PC, VERLIES VAN CONNECTIVITEIT, KOSTEN VAN VERVANGENDE DIENSTEN, BOETES, AANSPRAKEN VAN DERDEN) VOORTVLOEIEND UIT HET GEBRUIK OF DE ONMOGELIJKHEID OM DE SOFTWARE TE GEBRUIKEN, UIT BESLISSINGEN GENOMEN OP BASIS VAN DE UITVOER ERVAN, UIT HET GEBRUIK VAN DOOR HET PROGRAMMA GEDOWNLOADE GEGEVENS EN LIJSTEN OF UIT HET VERZENDEN VAN GEGEVENS NAAR EXTERNE DIENSTEN, ZELFS INDIEN OP DE MOGELIJKHEID VAN DERGELIJKE SCHADE IS GEWEZEN EN ONGEACHT DE GRONDSLAG VAN DE VORDERING (OVEREENKOMST, ONRECHTMATIGE DAAD, RISICOAANSPRAKELIJKHEID OF ANDERSZINS). In rechtsstelsels die een volledige uitsluiting niet toestaan, is de aansprakelijkheid beperkt tot het maximaal toegestane.

5. GEGEVENS, PRIVACY EN DIENSTEN VAN DERDEN
De software werkt lokaal en stuurt geen gegevens naar de auteur. E-mails, bijlagen en rapporten blijven op de pc, in de mappen die u kiest. Tijdens de analyse onthullen DNS-query's aan de DNS-servers de domeinen en IP's uit het bericht. De optionele functies die externe diensten raadplegen (DB-IP-databases, reputatielijsten, kaarten, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) sturen naar die diensten IP-adressen, domeinnamen, URL's of vingerafdrukken van bijlagen (niet de tekst van het bericht) en zijn onderworpen aan de voorwaarden en het privacybeleid van elke dienst, die u door het gebruik aanvaardt. Sommige diensten (bijvoorbeeld urlscan) kunnen ingediende URL's openbaar maken. De auteur is niet verantwoordelijk voor het gedrag van die diensten, hun kosten, limieten of storingen, noch voor de juistheid van de gegevens die ze teruggeven.

6. LICENTIES EN COMPONENTEN VAN DERDEN
De software wordt verspreid onder de GNU GPL v3 of later (bestand LICENSE); de verplichte naamsvermeldingen en de licenties van componenten en gegevens van derden (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow en andere) staan in NOTICE en THIRD_PARTY_NOTICES.md. U bent verplicht ze na te leven, in het bijzonder het verbod op het herverspreiden van gedownloade databases en lijsten. Deze voorwaarden komen bovenop de GPL en beperken de rechten om de code te kopiëren, wijzigen en verspreiden niet; de clausules 3 en 4 geven de secties 15 en 16 van de GPL v3 weer en vullen ze aan.

7. WIJZIGINGEN, TOEPASSELIJK RECHT EN SLOTBEPALINGEN
Deze voorwaarden kunnen in latere versies van de software worden bijgewerkt; bij de eerste start van een versie met nieuwe voorwaarden worden ze opnieuw voorgelegd. Is een clausule ongeldig, dan blijven de overige van kracht. Behoudens dwingende regels ter bescherming van u is Italiaans recht van toepassing. De software is niet bedoeld voor minderjarigen, noch voor toepassingen waarbij een storing letsel aan personen of schade aan zaken zou kunnen veroorzaken.

Door op "Ik accepteer" te drukken bevestigt u dat u alle bovenstaande punten hebt gelezen en aanvaard, dat u EmailSnex alleen gebruikt voor berichten die u mag analyseren, en dat u de volledige verantwoordelijkheid neemt voor uw gebruik en voor de beslissingen die u op basis van de resultaten neemt.
"""

_PL = """\
WARUNKI UŻYTKOWANIA I WYŁĄCZENIE ODPOWIEDZIALNOŚCI — EmailSnex
Wersja {v} z dnia {d}

Przeczytaj uważnie. Naciskając „Akceptuję", oświadczasz, że przeczytałeś(-aś), zrozumiałeś(-aś) i w pełni akceptujesz niniejsze warunki. Jeśli ich nie akceptujesz, naciśnij „Odrzucam": program zostanie zamknięty i nie możesz z niego korzystać.

1. CZYM JEST EMAILSNEX
EmailSnex to program do analizy śledczej wiadomości e-mail. Otwiera wybrane przez Ciebie pliki (.eml, .msg, .emlx, .mbox, .zip) lub wklejone nagłówki i ustala na ich podstawie trasę przez serwery, uwierzytelnienie (SPF, DKIM, DMARC, ARC), informacje DNS, położenie i organizację adresów IP, linki i załączniki, wskaźniki fałszerstwa lub zagrożenia, mapę, graf oraz raporty HTML, PDF i JSON. Nie otwiera linków i nie uruchamia załączników. Podczas analizy wykonuje zapytania DNS oraz, jeśli o to poprosisz lub to włączysz, odpytuje usługi stron trzecich (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo i podobne) za pomocą wprowadzonych przez Ciebie kluczy API.

2. DOZWOLONE UŻYCIE I ODPOWIEDZIALNOŚĆ UŻYTKOWNIKA
Oprogramowanie jest przeznaczone wyłącznie do analizy i bezpieczeństwa wiadomości, które masz prawo przetwarzać: Twoich własnych e-maili, wiadomości Twojej organizacji za jej zgodą lub otrzymanych w ramach zgodnego z prawem zlecenia. E-maile i ich załączniki zawierają dane osobowe nadawców, odbiorców i osób trzecich: wyłącznie Ty odpowiadasz za (a) sprawdzenie, czy przetwarzanie jest zgodne z prawem w Twoim kraju, również w zakresie ochrony danych osobowych i tajemnicy korespondencji; (b) właściwe przechowywanie wiadomości, zapisanych załączników, raportów i eksportów; (c) niewykorzystywanie wyników do nękania, zniesławiania lub oskarżania kogokolwiek bez dodatkowej weryfikacji. Używanie oprogramowania do celów niezgodnych z prawem jest zabronione. Analizowane załączniki i linki mogą być szkodliwe: ich otwieranie lub odwiedzanie odbywa się wyłącznie na Twoje ryzyko. Autor nie kontroluje i nie może kontrolować sposobu, w jaki go używasz.

3. BRAK GWARANCJI („TAK JAK JEST")
W MAKSYMALNYM ZAKRESIE DOZWOLONYM PRZEZ OBOWIĄZUJĄCE PRAWO PROGRAM JEST DOSTARCZANY „TAK JAK JEST" I „W MIARĘ DOSTĘPNOŚCI", BEZ JAKIEJKOLWIEK GWARANCJI, WYRAŹNEJ LUB DOROZUMIANEJ, W szczególności nie gwarantuje się, że: poziom zagrożenia, wskaźniki, wyniki SPF/DKIM/DMARC/ARC, geolokalizacje, nazwy organizacji (ASN), rozwiązania DNS i wyniki usług zewnętrznych są poprawne, kompletne, aktualne lub odpowiednie do podejmowania decyzji; e-mail oznaczony jako czysty jest naprawdę nieszkodliwy ani że oznaczony jako niebezpieczny jest naprawdę sfałszowany; trasa odtworzona z nagłówków, które nadawca może częściowo sfałszować, odpowiada trasie rzeczywistej; oprogramowanie jest wolne od podatności.

4. WYŁĄCZENIE ODPOWIEDZIALNOŚCI
W ŻADNYM WYPADKU, O ILE BEZWZGLĘDNIE OBOWIĄZUJĄCE PRZEPISY NIE STANOWIĄ INACZEJ, AUTOR, WSPÓŁTWÓRCY ANI DYSTRYBUTORZY OPROGRAMOWANIA NIE PONOSZĄ ODPOWIEDZIALNOŚCI WOBEC CIEBIE ANI OSÓB TRZECICH ZA JAKIEKOLWIEK SZKODY BEZPOŚREDNIE, POŚREDNIE, PRZYPADKOWE, SZCZEGÓLNE, PRZYKŁADOWE, KARNE LUB WYNIKOWE (W TYM M.IN. UTRATĘ LUB USZKODZENIE DANYCH, UTRATĘ ZYSKÓW, RENOMY LUB SZANS, PRZERWĘ W DZIAŁALNOŚCI, AWARIĘ LUB WADLIWE DZIAŁANIE KOMPUTERA, UTRATĘ ŁĄCZNOŚCI, KOSZTY USŁUG ZASTĘPCZYCH, KARY, ROSZCZENIA OSÓB TRZECICH) WYNIKAJĄCE Z UŻYCIA LUB NIEMOŻNOŚCI UŻYCIA OPROGRAMOWANIA, Z DECYZJI PODJĘTYCH NA PODSTAWIE JEGO WSKAZAŃ, Z UŻYCIA DANYCH I LIST POBRANYCH PRZEZ PROGRAM LUB Z WYSYŁANIA DANYCH DO USŁUG ZEWNĘTRZNYCH, NAWET JEŚLI POINFORMOWANO O MOŻLIWOŚCI TAKICH SZKÓD I NIEZALEŻNIE OD PODSTAWY ROSZCZENIA (UMOWA, CZYN NIEDOZWOLONY, ODPOWIEDZIALNOŚĆ NA ZASADZIE RYZYKA LUB INNA). W krajach, które nie dopuszczają całkowitego wyłączenia, odpowiedzialność jest ograniczona w maksymalnym dopuszczalnym zakresie.

5. DANE, PRYWATNOŚĆ I USŁUGI OSÓB TRZECICH
Oprogramowanie działa lokalnie i nie wysyła danych do autora. E-maile, załączniki i raporty pozostają na komputerze, w wybranych przez Ciebie folderach. Podczas analizy zapytania DNS ujawniają serwerom DNS domeny i adresy IP zawarte w wiadomości. Opcjonalne funkcje odpytujące usługi zewnętrzne (bazy DB-IP, listy reputacji, mapy, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) przekazują tym usługom adresy IP, nazwy domen, adresy URL lub skróty załączników (nie treść wiadomości) i podlegają warunkom oraz politykom prywatności każdej usługi, które akceptujesz, korzystając z nich. Niektóre usługi (np. urlscan) mogą upubliczniać przesłane adresy URL. Autor nie odpowiada za działanie tych usług, ich koszty, limity lub przerwy ani za dokładność zwracanych przez nie danych.

6. LICENCJE I KOMPONENTY OSÓB TRZECICH
Oprogramowanie jest rozpowszechniane na licencji GNU GPL v3 lub nowszej (plik LICENSE); obowiązkowe informacje o autorstwie i licencje komponentów oraz danych osób trzecich (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow i inne) znajdują się w plikach NOTICE i THIRD_PARTY_NOTICES.md. Masz obowiązek ich przestrzegać, w szczególności zakazu redystrybucji pobranych baz i list. Niniejsze warunki uzupełniają GPL i nie ograniczają jej praw do kopiowania, modyfikowania i rozpowszechniania kodu; klauzule 3 i 4 odtwarzają i uzupełniają sekcje 15 i 16 GPL v3.

7. ZMIANY, PRAWO WŁAŚCIWE I POSTANOWIENIA KOŃCOWE
Niniejsze warunki mogą być aktualizowane w kolejnych wersjach oprogramowania; przy pierwszym uruchomieniu wersji z nowymi warunkami zostaną one przedstawione ponownie. Jeśli którekolwiek postanowienie jest nieważne, pozostałe zachowują moc. Z zastrzeżeniem bezwzględnie obowiązujących przepisów chroniących Ciebie, stosuje się prawo włoskie. Oprogramowanie nie jest przeznaczone dla osób niepełnoletnich ani do zastosowań, w których awaria mogłaby spowodować obrażenia osób lub szkody w mieniu.

Naciskając „Akceptuję", potwierdzasz, że przeczytałeś i zaakceptowałeś wszystkie powyższe punkty, że będziesz używać EmailSnex wyłącznie do wiadomości, które masz prawo analizować, oraz że ponosisz pełną odpowiedzialność za sposób użycia i za decyzje podjęte na podstawie jego wyników.
"""

_EL = """\
ΟΡΟΙ ΧΡΗΣΗΣ ΚΑΙ ΑΠΟΠΟΙΗΣΗ ΕΥΘΥΝΗΣ — EmailSnex
Έκδοση {v} της {d}

Διαβάστε προσεκτικά. Πατώντας «Αποδέχομαι» δηλώνετε ότι διαβάσατε, κατανοήσατε και αποδέχεστε πλήρως τους παρόντες όρους. Αν δεν τους αποδέχεστε, πατήστε «Απορρίπτω»: το πρόγραμμα κλείνει και δεν μπορείτε να το χρησιμοποιήσετε.

1. ΤΙ ΕΙΝΑΙ ΤΟ EMAILSNEX
Το EmailSnex είναι πρόγραμμα εγκληματολογικής ανάλυσης email. Ανοίγει τα αρχεία που επιλέγετε (.eml, .msg, .emlx, .mbox, .zip) ή τις κεφαλίδες που επικολλάτε και εξάγει από αυτά τη διαδρομή μέσω των διακομιστών, την πιστοποίηση (SPF, DKIM, DMARC, ARC), πληροφορίες DNS, τη θέση και τον οργανισμό των διευθύνσεων IP, τους συνδέσμους και τα συνημμένα, ενδείξεις πλαστογράφησης ή κινδύνου, έναν χάρτη, ένα γράφημα και αναφορές HTML, PDF και JSON. Δεν ανοίγει συνδέσμους και δεν εκτελεί συνημμένα. Κατά την ανάλυση εκτελεί ερωτήματα DNS και, αν το ζητήσετε ή το ενεργοποιήσετε, ερωτά υπηρεσίες τρίτων (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo και παρόμοιες) μέσω των κλειδιών API που εισάγετε.

2. ΕΠΙΤΡΕΠΟΜΕΝΗ ΧΡΗΣΗ ΚΑΙ ΕΥΘΥΝΗ ΤΟΥ ΧΡΗΣΤΗ
Το λογισμικό προορίζεται αποκλειστικά για την ανάλυση και την ασφάλεια μηνυμάτων που έχετε δικαίωμα να επεξεργαστείτε: τα δικά σας email, του οργανισμού σας με την άδειά του, ή μηνύματα που λάβατε στο πλαίσιο νόμιμης ανάθεσης. Τα email και τα συνημμένα τους περιέχουν προσωπικά δεδομένα αποστολέων, παραληπτών και τρίτων: μόνο εσείς είστε υπεύθυνοι να (α) επαληθεύσετε ότι η επεξεργασία είναι νόμιμη στη χώρα σας, και ως προς την προστασία προσωπικών δεδομένων και το απόρρητο της αλληλογραφίας· (β) φυλάσσετε σωστά τα μηνύματα, τα αποθηκευμένα συνημμένα, τις αναφορές και τις εξαγωγές· (γ) μη χρησιμοποιείτε τα αποτελέσματα για να παρενοχλήσετε, να δυσφημίσετε ή να κατηγορήσετε κάποιον χωρίς περαιτέρω έλεγχο. Απαγορεύεται η χρήση του λογισμικού για παράνομους σκοπούς. Τα συνημμένα και οι σύνδεσμοι που αναλύονται μπορεί να είναι επιβλαβή: το άνοιγμα ή η επίσκεψή τους γίνεται αποκλειστικά με δική σας ευθύνη. Ο δημιουργός δεν ελέγχει και δεν μπορεί να ελέγξει τη χρήση που κάνετε.

3. ΚΑΜΙΑ ΕΓΓΥΗΣΗ («ΩΣ ΕΧΕΙ»)
ΣΤΟ ΜΕΓΙΣΤΟ ΒΑΘΜΟ ΠΟΥ ΕΠΙΤΡΕΠΕΙ Ο ΙΣΧΥΩΝ ΝΟΜΟΣ, ΤΟ ΠΡΟΓΡΑΜΜΑ ΠΑΡΕΧΕΤΑΙ «ΩΣ ΕΧΕΙ» ΚΑΙ «ΩΣ ΔΙΑΘΕΣΙΜΟ», ΧΩΡΙΣ ΚΑΝΕΝΟΣ ΕΙΔΟΥΣ ΕΓΓΥΗΣΗ, ΡΗΤΗ Ή ΣΙΩΠΗΡΗ, ΣΥΜΠΕΡΙΛΑΜΒΑΝΟΜΕΝΩΝ, ΕΝΔΕΙΚΤΙΚΑ, ΤΩΝ ΣΙΩΠΗΡΩΝ ΕΓΓΥΗΣΕΩΝ ΕΜΠΟΡΕΥΣΙΜΟΤΗΤΑΣ, ΚΑΤΑΛΛΗΛΟΤΗΤΑΣ ΓΙΑ ΣΥΓΚΕΚΡΙΜΕΝΟ ΣΚΟΠΟ, ΜΗ ΠΡΟΣΒΟΛΗΣ ΔΙΚΑΙΩΜΑΤΩΝ, ΑΚΡΙΒΕΙΑΣ, ΔΙΑΘΕΣΙΜΟΤΗΤΑΣ ΚΑΙ ΑΠΟΥΣΙΑΣ ΣΦΑΛΜΑΤΩΝ. ΟΛΟΣ Ο ΚΙΝΔΥΝΟΣ ΩΣ ΠΡΟΣ ΤΗΝ ΠΟΙΟΤΗΤΑ ΚΑΙ ΤΗΝ ΑΠΟΔΟΣΗ ΤΟΥ ΛΟΓΙΣΜΙΚΟΥ ΒΑΡΥΝΕΙ ΕΣΑΣ. ΑΝ ΤΟ ΛΟΓΙΣΜΙΚΟ ΑΠΟΔΕΙΧΘΕΙ ΕΛΑΤΤΩΜΑΤΙΚΟ, ΑΝΑΛΑΜΒΑΝΕΤΕ ΤΟ ΚΟΣΤΟΣ ΚΑΘΕ ΥΠΟΣΤΗΡΙΞΗΣ, ΕΠΙΣΚΕΥΗΣ Ή ΔΙΟΡΘΩΣΗΣ. Ειδικότερα δεν εγγυάται ότι: το επίπεδο κινδύνου, οι ενδείξεις, τα αποτελέσματα SPF/DKIM/DMARC/ARC, οι γεωεντοπισμοί, τα ονόματα οργανισμών (ASN), οι επιλύσεις DNS και τα αποτελέσματα των εξωτερικών υπηρεσιών είναι σωστά, πλήρη, ενημερωμένα ή κατάλληλα για τη λήψη αποφάσεων· ένα email που εμφανίζεται ως καθαρό είναι πράγματι αβλαβές ούτε ότι ένα που εμφανίζεται ως επικίνδυνο είναι πράγματι πλαστό· η διαδρομή που ανασυντίθεται από τις κεφαλίδες, τις οποίες ο αποστολέας μπορεί εν μέρει να πλαστογραφήσει, αντιστοιχεί στην πραγματική· το λογισμικό είναι απαλλαγμένο από ευπάθειες.

4. ΑΠΟΠΟΙΗΣΗ ΕΥΘΥΝΗΣ
ΣΕ ΚΑΜΙΑ ΠΕΡΙΠΤΩΣΗ, ΕΚΤΟΣ ΑΝ ΟΡΙΖΕΤΑΙ ΔΙΑΦΟΡΕΤΙΚΑ ΑΠΟ ΑΝΑΓΚΑΣΤΙΚΟ ΔΙΚΑΙΟ, Ο ΔΗΜΙΟΥΡΓΟΣ, ΟΙ ΣΥΝΕΡΓΑΤΕΣ Ή ΟΙ ΔΙΑΝΟΜΕΙΣ ΤΟΥ ΛΟΓΙΣΜΙΚΟΥ ΔΕΝ ΕΥΘΥΝΟΝΤΑΙ ΑΠΕΝΑΝΤΙ ΣΑΣ Ή ΑΠΕΝΑΝΤΙ ΣΕ ΤΡΙΤΟΥΣ ΓΙΑ ΟΠΟΙΑΔΗΠΟΤΕ ΑΜΕΣΗ, ΕΜΜΕΣΗ, ΤΥΧΑΙΑ, ΕΙΔΙΚΗ, ΠΑΡΑΔΕΙΓΜΑΤΙΚΗ, ΤΙΜΩΡΗΤΙΚΗ Ή ΑΠΟΘΕΤΙΚΗ ΖΗΜΙΑ (ΣΥΜΠΕΡΙΛΑΜΒΑΝΟΜΕΝΗΣ, ΧΩΡΙΣ ΠΕΡΙΟΡΙΣΜΟ, ΤΗΣ ΑΠΩΛΕΙΑΣ Ή ΑΛΛΟΙΩΣΗΣ ΔΕΔΟΜΕΝΩΝ, ΤΗΣ ΑΠΩΛΕΙΑΣ ΚΕΡΔΩΝ, ΦΗΜΗΣ Ή ΕΥΚΑΙΡΙΩΝ, ΤΗΣ ΔΙΑΚΟΠΗΣ ΔΡΑΣΤΗΡΙΟΤΗΤΑΣ, ΤΗΣ ΒΛΑΒΗΣ Ή ΔΥΣΛΕΙΤΟΥΡΓΙΑΣ ΤΟΥ ΥΠΟΛΟΓΙΣΤΗ, ΤΗΣ ΑΠΩΛΕΙΑΣ ΣΥΝΔΕΣΙΜΟΤΗΤΑΣ, ΤΟΥ ΚΟΣΤΟΥΣ ΥΠΟΚΑΤΑΣΤΑΤΩΝ ΥΠΗΡΕΣΙΩΝ, ΠΡΟΣΤΙΜΩΝ, ΑΞΙΩΣΕΩΝ ΤΡΙΤΩΝ) ΠΟΥ ΠΡΟΚΥΠΤΕΙ ΑΠΟ ΤΗ ΧΡΗΣΗ Ή ΤΗΝ ΑΔΥΝΑΜΙΑ ΧΡΗΣΗΣ ΤΟΥ ΛΟΓΙΣΜΙΚΟΥ, ΑΠΟ ΑΠΟΦΑΣΕΙΣ ΠΟΥ ΕΛΗΦΘΗΣΑΝ ΒΑΣΕΙ ΤΩΝ ΕΝΔΕΙΞΕΩΝ ΤΟΥ, ΑΠΟ ΤΗ ΧΡΗΣΗ ΔΕΔΟΜΕΝΩΝ ΚΑΙ ΛΙΣΤΩΝ ΠΟΥ ΚΑΤΕΒΑΣΕ ΤΟ ΠΡΟΓΡΑΜΜΑ Ή ΑΠΟ ΤΗΝ ΑΠΟΣΤΟΛΗ ΔΕΔΟΜΕΝΩΝ ΣΕ ΕΞΩΤΕΡΙΚΕΣ ΥΠΗΡΕΣΙΕΣ, ΑΚΟΜΗ ΚΑΙ ΑΝ ΕΧΕΙ ΓΙΝΕΙ ΓΝΩΣΤΗ Η ΠΙΘΑΝΟΤΗΤΑ ΤΕΤΟΙΩΝ ΖΗΜΙΩΝ ΚΑΙ ΑΝΕΞΑΡΤΗΤΑ ΑΠΟ ΤΗ ΝΟΜΙΚΗ ΒΑΣΗ ΤΗΣ ΑΞΙΩΣΗΣ (ΣΥΜΒΑΣΗ, ΑΔΙΚΟΠΡΑΞΙΑ, ΑΝΤΙΚΕΙΜΕΝΙΚΗ ΕΥΘΥΝΗ Ή ΑΛΛΗ). Στις χώρες που δεν επιτρέπουν πλήρη αποκλεισμό, η ευθύνη περιορίζεται στον μέγιστο επιτρεπτό βαθμό.

5. ΔΕΔΟΜΕΝΑ, ΑΠΟΡΡΗΤΟ ΚΑΙ ΥΠΗΡΕΣΙΕΣ ΤΡΙΤΩΝ
Το λογισμικό λειτουργεί τοπικά και δεν στέλνει δεδομένα στον δημιουργό. Τα email, τα συνημμένα και οι αναφορές παραμένουν στον υπολογιστή, στους φακέλους που επιλέγετε. Κατά την ανάλυση, τα ερωτήματα DNS αποκαλύπτουν στους διακομιστές DNS τους τομείς και τις IP που περιέχει το μήνυμα. Οι προαιρετικές λειτουργίες που ερωτούν εξωτερικές υπηρεσίες (βάσεις DB-IP, λίστες φήμης, χάρτες, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) διαβιβάζουν σε αυτές διευθύνσεις IP, ονόματα τομέων, URL ή αποτυπώματα συνημμένων (όχι το κείμενο του μηνύματος) και υπόκεινται στους όρους και τις πολιτικές απορρήτου κάθε υπηρεσίας, τους οποίους αποδέχεστε χρησιμοποιώντας τις. Ορισμένες υπηρεσίες (π.χ. urlscan) μπορεί να δημοσιοποιήσουν τα URL που υποβάλλονται. Ο δημιουργός δεν ευθύνεται για τη συμπεριφορά αυτών των υπηρεσιών, το κόστος, τα όρια ή τις διακοπές τους, ούτε για την ακρίβεια των δεδομένων που επιστρέφουν.

6. ΑΔΕΙΕΣ ΚΑΙ ΣΤΟΙΧΕΙΑ ΤΡΙΤΩΝ
Το λογισμικό διανέμεται υπό την άδεια GNU GPL v3 ή νεότερη (αρχείο LICENSE)· οι υποχρεωτικές αναφορές και οι άδειες των στοιχείων και δεδομένων τρίτων (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow και άλλα) βρίσκονται στα NOTICE και THIRD_PARTY_NOTICES.md. Οφείλετε να τις τηρείτε, ιδίως την απαγόρευση αναδιανομής των βάσεων και λιστών που κατεβάσατε. Οι παρόντες όροι προστίθενται στη GPL και δεν περιορίζουν τα δικαιώματα αντιγραφής, τροποποίησης και αναδιανομής του κώδικα· οι ρήτρες 3 και 4 αναπαράγουν και συμπληρώνουν τις ενότητες 15 και 16 της GPL v3.

7. ΤΡΟΠΟΠΟΙΗΣΕΙΣ, ΕΦΑΡΜΟΣΤΕΟ ΔΙΚΑΙΟ ΚΑΙ ΤΕΛΙΚΕΣ ΡΗΤΡΕΣ
Οι παρόντες όροι μπορεί να ενημερωθούν σε επόμενες εκδόσεις του λογισμικού· στο πρώτο άνοιγμα έκδοσης με νέους όρους θα σας ζητηθεί ξανά η αποδοχή. Αν κάποια ρήτρα είναι άκυρη, οι υπόλοιπες παραμένουν σε ισχύ. Με την επιφύλαξη αναγκαστικών διατάξεων για την προστασία σας, εφαρμόζεται το ιταλικό δίκαιο. Το λογισμικό δεν προορίζεται για ανηλίκους ούτε για χρήσεις στις οποίες μια δυσλειτουργία θα μπορούσε να προκαλέσει βλάβη σε πρόσωπα ή πράγματα.

Πατώντας «Αποδέχομαι» επιβεβαιώνετε ότι διαβάσατε και αποδεχθήκατε όλα τα παραπάνω σημεία, ότι θα χρησιμοποιείτε το EmailSnex μόνο για μηνύματα που έχετε δικαίωμα να αναλύσετε και ότι αναλαμβάνετε πλήρως την ευθύνη για τη χρήση του και για τις αποφάσεις που λαμβάνετε με βάση τα αποτελέσματά του.
"""

_SQ = """\
KUSHTET E PËRDORIMIT DHE PËRJASHTIMI I PËRGJEGJËSISË — EmailSnex
Versioni {v} i datës {d}

Lexoni me kujdes. Duke shtypur "Pranoj" deklaroni se i keni lexuar, kuptuar dhe pranuar plotësisht këto kushte. Nëse nuk i pranoni, shtypni "Refuzoj": programi mbyllet dhe nuk mund ta përdorni.

1. ÇFARË ËSHTË EMAILSNEX
EmailSnex është një program për analizën forenzike të email-eve. Hap skedarët që zgjidhni (.eml, .msg, .emlx, .mbox, .zip) ose kokat që ngjitni dhe nxjerr prej tyre rrugën nëpër serverë, autentikimin (SPF, DKIM, DMARC, ARC), informacionet DNS, vendndodhjen dhe organizatën e adresave IP, lidhjet dhe bashkëngjitjet, treguesit e falsifikimit ose të rrezikut, një hartë, një graf dhe raporte HTML, PDF dhe JSON. Nuk hap lidhjet dhe nuk ekzekuton bashkëngjitjet. Gjatë analizës kryen pyetje DNS dhe, nëse e kërkoni ose e aktivizoni, pyet shërbime të palëve të treta (VirusTotal, AbuseIPDB, abuse.ch, urlscan, OTX, Shodan, ipinfo dhe të ngjashme) me çelësat API që futni ju.

2. PËRDORIMI I LEJUAR DHE PËRGJEGJËSIA E PËRDORUESIT
Softueri është i destinuar ekskluzivisht për analizën dhe sigurinë e mesazheve që keni të drejtë t'i përpunoni: email-et tuaja, ato të organizatës suaj me lejen e saj, ose mesazhe të marra në kuadër të një detyre të ligjshme. Email-et dhe bashkëngjitjet e tyre përmbajnë të dhëna personale të dërguesve, marrësve dhe palëve të treta: vetëm ju jeni përgjegjës për (a) të verifikuar që përpunimi është i ligjshëm në vendin tuaj, edhe për mbrojtjen e të dhënave personale dhe fshehtësinë e korrespondencës; (b) ruajtjen e duhur të mesazheve, bashkëngjitjeve të ruajtura, raporteve dhe eksportimeve; (c) mospërdorimin e rezultateve për të ngacmuar, shpifur ose akuzuar dikë pa verifikime të mëtejshme. Ndalohet përdorimi i softuerit për qëllime të paligjshme. Bashkëngjitjet dhe lidhjet e analizuara mund të jenë të dëmshme: hapja ose vizitimi i tyre bëhet vetëm në rrezikun tuaj. Autori nuk e kontrollon dhe nuk mund ta kontrollojë përdorimin që i bëni.

3. ASNJË GARANCI ("SIÇ ËSHTË")
NË MASËN MAKSIMALE TË LEJUAR NGA LIGJI I ZBATUESHËM, PROGRAMI OFROHET "SIÇ ËSHTË" DHE "SIÇ ËSHTË I DISPONUESHËM", PA ASNJË LLOJ GARANCIE, TË SHPREHUR OSE TË NËNKUPTUAR, PËRFSHIRË, POR PA U KUFIZUAR NË TO, GARANCITË E NËNKUPTUARA TË TREGTUESHMËRISË, PËRSHTATSHMËRISË PËR NJË QËLLIM TË CAKTUAR, MOSSHKELJES, SAKTËSISË, DISPONUESHMËRISË DHE MUNGESËS SË GABIMEVE. I GJITHË RREZIKU LIDHUR ME CILËSINË DHE PERFORMANCËN E SOFTUERIT ËSHTË I JUAJI. NËSE SOFTUERI RREZULTON I DEFEKTSHËM, JU MERRNI PËRSIPËR KOSTON E ÇDO ASISTENCE, RIPARIMI OSE KORRIGJIMI. Në veçanti nuk garantohet që: niveli i rrezikut, treguesit, rezultatet SPF/DKIM/DMARC/ARC, gjeolokalizimet, emrat e organizatave (ASN), zgjidhjet DNS dhe rezultatet e shërbimeve të jashtme janë të sakta, të plota, të përditësuara ose të përshtatshme për marrjen e vendimeve; një email i shënuar si i pastër është vërtet i padëmshëm, as që një i shënuar si i rrezikshëm është vërtet i falsifikuar; rruga e rindërtuar nga kokat, të cilat dërguesi mund t'i falsifikojë pjesërisht, përputhet me rrugën reale; softueri është pa dobësi.

4. PËRJASHTIMI I PËRGJEGJËSISË
NË ASNJË RAST, PËRVEÇ KUR LIGJI I DETYRUESHËM PARASHIKON NDRYSHE, AUTORI, BASHKËPUNËTORËT OSE SHPËRNDARËSIT E SOFTUERIT NUK DO TË JENË PËRGJEGJËS NDAJ JUSH OSE NDAJ PALËVE TË TRETA PËR ÇFARËDO DËMI TË DREJTPËRDREJTË, TË TËRTHORTË, TË RASTËSISHËM, TË VEÇANTË, SHEMBULLOR, NDËSHKUES OSE PASUES (PËRFSHIRË, PA KUFIZIM, HUMBJEN OSE DËMTIMIN E TË DHËNAVE, HUMBJEN E FITIMEVE, TË REPUTACIONIT OSE TË MUNDËSIVE, NDËRPRERJEN E VEPRIMTARISË, PRISHJEN OSE KEQFUNKSIONIMIN E PC-SË, HUMBJEN E LIDHSHMËRISË, KOSTON E SHËRBIMEVE ZËVENDËSUESE, GJOBAT, PRETENDIMET E PALËVE TË TRETA) QË RRJEDHIN NGA PËRDORIMI OSE PAMUNDËSIA PËR TË PËRDORUR SOFTUERIN, NGA VENDIMET E MARRA MBI BAZËN E TREGUESVE TË TIJ, NGA PËRDORIMI I TË DHËNAVE DHE LISTAVE TË SHKARKUARA NGA PROGRAMI OSE NGA DËRGIMI I TË DHËNAVE TE SHËRBIME TË JASHTME, EDHE NËSE ËSHTË NJOFTUAR MUNDËSIA E DËMEVE TË TILLA DHE PAVARËSISHT BAZËS LIGJORE TË PRETENDIMIT (KONTRATË, SHKELJE, PËRGJEGJËSI OBJEKTIVE OSE TJETËR). Në vendet që nuk e lejojnë përjashtimin e plotë, përgjegjësia kufizohet në masën maksimale të lejuar.

5. TË DHËNAT, PRIVATËSIA DHE SHËRBIMET E PALËVE TË TRETA
Softueri funksionon lokalisht dhe nuk i dërgon të dhëna autorit. Email-et, bashkëngjitjet dhe raportet mbeten në PC, në dosjet që zgjidhni. Gjatë analizës, pyetjet DNS u zbulojnë serverëve DNS domenet dhe IP-të që përmban mesazhi. Funksionet opsionale që pyesin shërbime të jashtme (bazat DB-IP, listat e reputacionit, hartat, ip-api.com, VirusTotal, AbuseIPDB, abuse.ch, Google Safe Browsing, urlscan, OTX, Shodan, ipinfo, RDAP, DNSBL) u transmetojnë këtyre shërbimeve adresa IP, emra domenesh, URL ose gjurmë të bashkëngjitjeve (jo tekstin e mesazhit) dhe u nënshtrohen kushteve dhe politikave të privatësisë së secilit shërbim, të cilat i pranoni duke i përdorur. Disa shërbime (p.sh. urlscan) mund t'i bëjnë publike URL-të e dërguara. Autori nuk është përgjegjës për sjelljen e këtyre shërbimeve, kostot, kufijtë ose ndërprerjet e tyre, as për saktësinë e të dhënave që kthejnë.

6. LICENCAT DHE KOMPONENTËT E PALËVE TË TRETA
Softueri shpërndahet nën licencën GNU GPL v3 ose më të re (skedari LICENSE); atribuimet e detyrueshme dhe licencat e komponentëve dhe të dhënave të palëve të treta (DB-IP CC BY 4.0, Natural Earth, CustomTkinter, Pillow dhe të tjera) janë në NOTICE dhe THIRD_PARTY_NOTICES.md. Jeni të detyruar t'i respektoni, veçanërisht ndalimin e rishpërndarjes së bazave dhe listave të shkarkuara. Këto kushte u shtohen kushteve të GPL dhe nuk kufizojnë të drejtat e saj për kopjimin, modifikimin dhe rishpërndarjen e kodit; klauzolat 3 dhe 4 riprodhojnë dhe plotësojnë seksionet 15 dhe 16 të GPL v3.

7. NDRYSHIMET, LIGJI I ZBATUESHËM DHE DISPOZITAT PËRFUNDIMTARE
Këto kushte mund të përditësohen në versionet e mëvonshme të softuerit; në hapjen e parë të një versioni me kushte të reja do t'ju kërkohen përsëri. Nëse një pikë është e pavlefshme, të tjerat mbeten në fuqi. Me përjashtim të normave të detyrueshme në mbrojtjen tuaj, zbatohet ligji italian. Softueri nuk është i destinuar për të miturit as për përdorime ku një mosfunksionim mund të shkaktojë dëme ndaj personave ose sendeve.

Duke shtypur "Pranoj" konfirmoni se i keni lexuar dhe pranuar të gjitha pikat e mësipërme, se do ta përdorni EmailSnex vetëm për mesazhe që keni të drejtë t'i analizoni dhe se merrni përsipër çdo përgjegjësi për përdorimin dhe për vendimet që merrni mbi bazën e rezultateve të tij.
"""

TEXTS = {"it": _IT, "en": _EN, "de": _DE, "fr": _FR, "es": _ES, "nl": _NL, "pl": _PL, "el": _EL, "sq": _SQ}

# etichette dei pulsanti, nella lingua dei termini (non passano da tr: devono seguire la lingua scelta nella finestra)
LABELS = {
    "it": ("Termini d'uso", "Accetto", "Rifiuto", "Scegli la lingua", "Leggi i termini fino in fondo: con Rifiuto il programma si chiude."),
    "en": ("Terms of use", "I accept", "I decline", "Choose your language", "Read the terms to the end: with Decline the program closes."),
    "de": ("Nutzungsbedingungen", "Ich akzeptiere", "Ich lehne ab", "Sprache wählen", "Lesen Sie die Bedingungen bis zum Ende: mit Ablehnen wird das Programm beendet."),
    "fr": ("Conditions d'utilisation", "J'accepte", "Je refuse", "Choisissez la langue", "Lisez les conditions jusqu'au bout : avec Refuser, le programme se ferme."),
    "es": ("Términos de uso", "Acepto", "Rechazo", "Elija el idioma", "Lea los términos hasta el final: con Rechazo el programa se cierra."),
    "nl": ("Gebruiksvoorwaarden", "Ik accepteer", "Ik weiger", "Kies uw taal", "Lees de voorwaarden tot het einde: met Weigeren sluit het programma af."),
    "pl": ("Warunki użytkowania", "Akceptuję", "Odrzucam", "Wybierz język", "Przeczytaj warunki do końca: po Odrzucam program się zamknie."),
    "el": ("Όροι χρήσης", "Αποδέχομαι", "Απορρίπτω", "Επιλέξτε γλώσσα", "Διαβάστε τους όρους μέχρι το τέλος: με Απορρίπτω το πρόγραμμα κλείνει."),
    "sq": ("Kushtet e përdorimit", "Pranoj", "Refuzoj", "Zgjidhni gjuhën", "Lexoni kushtet deri në fund: me Refuzoj programi mbyllet."),
}


def text(lang: str) -> str:
    """Il testo completo dei termini nella lingua (italiano se la lingua non c'e')."""
    return TEXTS.get(lang, _IT).format(v=TERMS_VERSION, d=TERMS_DATE)


def labels(lang: str) -> tuple[str, str, str, str, str]:
    """(titolo, Accetto, Rifiuto, Scegli la lingua, nota) nella lingua."""
    return LABELS.get(lang, LABELS["it"])


def markdown() -> str:
    """TERMS.md: tutte le lingue, una sezione per lingua."""
    from .i18n import LANGUAGES
    out = ["# EmailSnex — Terms of use / Termini d'uso", "",
           f"Version {TERMS_VERSION} ({TERMS_DATE}). Generated from `mailsnex/terms.py` "
           "(`python -m mailsnex.terms > TERMS.md`). The program shows these terms in the chosen "
           "language on first launch and keeps the acceptance (version and date) in `config.json`; they are "
           "shown again when the version changes. Also available from the *Info e licenze* window.", ""]
    for code in ("it", "en", "de", "fr", "es", "nl", "pl", "el", "sq"):
        out += [f"## {LANGUAGES[code]} ({code})", "", "```text", text(code).rstrip(), "```", ""]
    return "\n".join(out)


if __name__ == "__main__":
    import sys
    sys.stdout.write(markdown())
