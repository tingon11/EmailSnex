# EmailSnex — Benutzerhandbuch

## Wozu dient es

EmailSnex dient dazu, **das Risiko einer E-Mail zu bewerten**. Wenn Sie eine Nachricht erhalten, die Ihnen seltsam vorkommt (eine Bank, die Sie bittet, Ihr Passwort zu bestätigen, ein Paketdienst, der eine kleine Zahlung verlangt, eine unerwartete Rechnung im Anhang), hilft Ihnen EmailSnex herauszufinden, bevor Sie klicken oder antworten, ob es sich um Phishing, Betrug oder eine echte Nachricht handelt.

Sie geben die E-Mail-Datei hinein und erhalten:

- eine **Risikostufe von 0 bis 5**, von „kein Signal“ bis „gefährlich“ (siehe [Die Gefahrenskala](#5-die-gefahrenskala));
- die **Gründe** für das Urteil, also die gefundenen Indikatoren, jeder mit Erklärung;
- die **Belege**: woher die E-Mail kam, wer sie wirklich gesendet hat, wohin die Links führen, was die Anhänge enthalten;
- einen **Bericht** als HTML und PDF zum Aufbewahren oder zum Weiterleiten an die IT-Sicherheit.

Es richtet sich sowohl an Laien, die eine klare Antwort wollen, als auch an Fachleute, die beruflich E-Mails analysieren.

EmailSnex analysiert eine verdächtige E-Mail und sagt Ihnen, wie gefährlich sie ist und warum. Es rekonstruiert den Weg zwischen den Servern, prüft die Authentifizierung (SPF, DKIM, DMARC, ARC), untersucht Links und Anhänge und zeigt alles auf einer Karte und in einem Graphen. Es arbeitet **nur lesend**: Die Datei wird nicht verändert, Links werden nicht geöffnet und Anhänge werden nie ausgeführt.

Die orangen Zahlen auf den Bildern entsprechen den nummerierten Listen im Text.

## Inhalt

1. [Vor dem Start](#1-vor-dem-start)
2. [Erster Start: Sprache und Nutzungsbedingungen](#2-erster-start-sprache-und-nutzungsbedingungen)
3. [Das Hauptfenster](#3-das-hauptfenster)
4. [Eine E-Mail öffnen](#4-eine-e-mail-öffnen)
5. [Die Gefahrenskala](#5-die-gefahrenskala)
6. [Übersicht](#6-übersicht)
7. [Indikatoren](#7-indikatoren)
8. [Weg](#8-weg)
9. [Karte](#9-karte)
10. [Graph](#10-graph)
11. [Authentifizierung](#11-authentifizierung)
12. [Header](#12-header)
13. [Links](#13-links)
14. [Anhänge](#14-anhänge)
15. [Tiefenanalyse](#15-tiefenanalyse)
16. [Externe Dienste](#16-externe-dienste)
17. [DNS](#17-dns)
18. [Einstellungen](#18-einstellungen)
19. [Berichte und Exporte](#19-berichte-und-exporte)
20. [Mehrere E-Mails vergleichen](#20-mehrere-e-mails-vergleichen)
21. [Das Handbuch](#21-das-handbuch)
22. [Informationen und Lizenzen](#22-informationen-und-lizenzen)
23. [Tipps und häufige Probleme](#23-tipps-und-häufige-probleme)

---

## 1. Vor dem Start

EmailSnex läuft unter Windows 10 und 11 und installiert nichts im System.

Diese Formate können Sie öffnen:

- `.eml` (das Standardformat, das fast jedes Mailprogramm speichern kann);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (Archiv mit mehreren Nachrichten: Sie wählen, welche analysiert wird);
- `.zip` mit einer E-Mail darin;
- `.txt` nur mit den Headern.

Für eine vollständige Analyse verwenden Sie die **Originaldatei**: Eine weitergeleitete E-Mail verliert die Header des Absenders und zeigt nur Ihren eigenen Server.

Mit ausgeschalteten Schaltern läuft die Analyse **vollständig offline**: Keine Anfrage verlässt den PC. Die Online-Funktionen (DNS und externe Dienste) starten nur, wenn Sie sie einschalten.

## 2. Erster Start: Sprache und Nutzungsbedingungen

Beim ersten Start erscheint ein Fenster, das sich weder schließen noch hinter andere Fenster schieben lässt.

![Sprachauswahl](01-language.png)

1. **Wählen Sie die Sprache**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά oder Shqip. Sie lässt sich später in den Einstellungen ändern.

![Nutzungsbedingungen](02-terms.png)

1. **Lesen Sie die Nutzungsbedingungen** in der gewählten Sprache.
2. **Ich akzeptiere** wird erst aktiv, wenn Sie den Text bis zum Ende gescrollt haben.
3. **Ich lehne ab** schließt das Programm.

Die Zustimmung wird gespeichert: Das Fenster erscheint nur wieder, wenn sich die Version der Bedingungen ändert. Die Bedingungen lassen sich in den Einstellungen und unter [Informationen und Lizenzen](#22-informationen-und-lizenzen) erneut lesen.

## 3. Das Hauptfenster

![Hauptfenster](03-main.png)

1. **E-Mail öffnen…** (Strg+O) wählt die zu analysierende Datei. Siehe [Eine E-Mail öffnen](#4-eine-e-mail-öffnen).
2. **Header einfügen…** analysiert aus dem Mailprogramm kopierte Header, ohne Datei.
3. **Neu analysieren** (F5) wiederholt die Analyse derselben Datei, zum Beispiel nach dem Einschalten der DNS-Anfragen.
4. **E-Mails vergleichen…** sucht Gemeinsamkeiten mehrerer E-Mails. Siehe [Mehrere E-Mails vergleichen](#20-mehrere-e-mails-vergleichen).
5. **Dienste abfragen** sendet Domains, IPs, URLs und Hashes an die externen Dienste (nie den Inhalt der E-Mail). Darunter steht, welche Dienste aktiv sind. Siehe [Externe Dienste](#16-externe-dienste).
6. **Daten**: **Bericht erstellen**, **JSON exportieren**, **IOCs exportieren (STIX · MISP)**, **Anhänge speichern…** und **Export-Ordner öffnen**. Siehe [Berichte und Exporte](#19-berichte-und-exporte).
7. **Optionen**: **DNS-Anfragen (online)** prüft SPF, DKIM und DMARC wirklich und sucht die Namen der Server; **Externe Dienste automatisch** fragt die Dienste bei jeder geöffneten E-Mail ab.
8. **Status**: das Ergebnis von SPF, DKIM, DMARC, ARC und die Gefährlichkeit, immer sichtbar.
9. Der Name der geöffneten E-Mail. Die Schaltfläche 📂 öffnet eine andere Datei.
10. **Handbuch** (F1) öffnet dieses Handbuch.
11. **OFFLINE** oder **ONLINE · DNS** und das Urteil mit den Punkten.
12. Die Karten oben fassen die E-Mail zusammen: **Gefährlichkeit**, **SPF · DKIM · DMARC**, **Stationen** (durchlaufene Server), **Zustelldauer**, **Indikatoren** und **Links · Anhänge**.
13. Die Tabs der Analyse: Einstellungen, Übersicht, Indikatoren, Weg, Karte, Graph, Authentifizierung, Header, Links, Anhänge, Tiefenanalyse, Dienste und DNS. Die Zahl neben dem Namen gibt an, wie viele Einträge er enthält.
14. **Details**: alles, was über die in einer Tabelle gewählte Zeile, den Punkt auf der Karte oder den Knoten im Graphen bekannt ist.
15. **Log**: was das Programm Schritt für Schritt getan hat, Fehler in Rot.
16. Die Leiste unten zeigt die letzte Meldung. Rechts stehen die Tastenkürzel und der Link **Informationen und Lizenzen**.

Jede neue E-Mail oder jeder neue Vergleich leert alle Ansichten mit den vorherigen Daten.

## 4. Eine E-Mail öffnen

- **E-Mail öffnen…** (Strg+O): Wählen Sie eine `.eml`-, `.msg`-, `.emlx`-, `.mbox`-, `.zip`- oder `.txt`-Datei. Bei einer `.mbox` erscheint die Liste der Nachrichten; mit **Andere Nachricht aus der mbox** wählen Sie danach eine andere.
- Sie können eine Datei auch öffnen, indem Sie sie auf das EmailSnex-Symbol ziehen.
- **Header einfügen…** öffnet ein Fenster, in das Sie die Header (oder die ganze Nachricht) einfügen:

![Header einfügen](18-paste.png)

1. Wo die Header zu finden sind: in Gmail ⋮ → **Original anzeigen**; in Outlook **Datei → Eigenschaften → Internetkopfzeilen**; in Outlook im Web ⋯ → **Ansicht → Nachrichtendetails anzeigen**.
2. Fügen Sie den Text hier ein.
3. **Analysieren** startet die Analyse.
4. **Abbrechen** schließt das Fenster.

Ohne den Inhalt der Nachricht fehlen Links und Anhänge: Weg, Authentifizierung und Header werden trotzdem analysiert.

## 5. Die Gefahrenskala

Jeder gefundene Indikator zählt Punkte. Die Summe ergibt die Stufe von 0 bis 5:

| Stufe | Punkte | Bedeutung |
|---|---|---|
| 0 | 0 | kein Hinweis |
| 1 | 1–2 | ein paar ungewöhnliche Details |
| 2 | 3–4 | genau ansehen |
| 3 | 5–7 | verdächtig |
| 4 | 8–11 | sehr verdächtig |
| 5 | 12 oder mehr | gefährlich |

Gültige SPF-, DKIM- und DMARC-Ergebnisse sagen nur, dass die E-Mail wirklich von der Absenderdomain verschickt wurde, nicht dass diese Domain vertrauenswürdig ist. Viele Phishing-Mails nutzen Domains, die vor wenigen Tagen gekauft und korrekt authentifiziert wurden: Darum zählen auch das Alter der Domains, Namen, die bekannte Marken nachahmen, Links und Anhänge.

Eine niedrige Punktzahl garantiert nicht, dass die E-Mail sicher ist.

## 6. Übersicht

![Übersicht](04-summary.png)

1. **Das Urteil**: Stufe, Punkte und Anzahl der Indikatoren. Darunter stehen die schwersten Indikatoren.
2. **Die Skala** für die Stufe, mit der Stufe dieser E-Mail hervorgehoben.
3. **Absender und Empfänger**: Betreff, Absender (Von), Empfänger, Antwort an, Return-Path, Datum, Message-ID und das zum Versand benutzte Programm.
4. Werte in Orange sind **verdächtig**: Hier gingen die Antworten an eine Gmail-Adresse, die nicht die des Absenders ist.
5. **Authentifizierung**: die Zusammenfassung von SPF, DKIM, DMARC und ARC. Weiter unten folgen der **Weg** zwischen den Servern und der **Inhalt** (Text, HTML, Links, Anhänge).

Ganz unten in der Zusammenfassung, im Teil **File**, stehen Name, Format, Größe und Pfad der Datei sowie ihre **Hashes MD5, SHA-1 und SHA-256**. Sie werden über die Datei genau so berechnet, wie sie auf der Festplatte liegt, vor jeder Verarbeitung, und dienen als **Beweiskette** (Chain of Custody): Wer den Hash derselben Datei neu berechnet (zum Beispiel unter Windows mit `certutil -hashfile datei.eml SHA256`), muss denselben Wert erhalten. So lässt sich belegen, dass die analysierte Datei genau die empfangene ist und nicht verändert wurde. Bei .msg-, .mbox- und .zip-Dateien gibt es zusätzlich den **SHA-256 der Nachricht**, die tatsächlich aus der Datei entnommen und analysiert wurde.

## 7. Indikatoren

![Indikatoren](05-indicators.png)

1. **Punkte**: wie stark der Indikator die Gefährlichkeit beeinflusst.
2. **Kategorie**: Identität, Weg, Authentifizierung, Inhalt, Anhänge oder externe Dienste.
3. **Indikator**: was gefunden wurde, in einfachen Worten.
4. **Detail**: der Beweis (der Header, der Link, der Hash…).
5. **Details**: Wählen Sie eine Zeile, um die vollständige Erklärung zu lesen.

Die Indikatoren sind vom schwersten an sortiert. Die Farbe der Zeile folgt der Gefahrenskala.

## 8. Weg

![Weg](06-route.png)

1. **#**: die Reihenfolge der Stationen, vom Absender zum Empfänger.
2. **IP** des Servers, der die E-Mail an die nächste Station übergeben hat.
3. **Position** und **Org / ASN**: Stadt, Land und Organisation, die die IP verwaltet.
4. **Verzögerung** gegenüber der vorherigen Station. Eine negative Verzögerung bedeutet eine falsche Uhr oder einen gefälschten Header.
5. **Details** der gewählten Station: angegebener Name (HELO), Reverse-DNS, Reputation der IP, Protokoll, TLS-Verschlüsselung und der Originaltext des `Received`-Headers.

Ein Doppelklick auf eine Zeile öffnet die Karte. In den Headern liest sich der Weg von unten nach oben: EmailSnex bringt ihn bereits in die richtige Reihenfolge.

## 9. Karte

![Karte](07-map.png)

1. **Die Legende**: Server des Wegs, Empfänger, IPs der Links und weitere IPs aus den Headern, in den Farben der Gefahrenskala.
2. **Der Weg der E-Mail** ist die orange Linie. Die Schaltfläche oben mit der Absenderdomain blendet sie aus und wieder ein.
3. **⧉** löst die Karte in ein eigenes Fenster (praktisch mit zwei Bildschirmen). **Wieder andocken** setzt sie zurück.
4. **◐** färbt die durchlaufenen Länder.
5. **Ein Server**: Die Zahl ist die Station, die Farbe die Gefährlichkeit. Klick auf den Punkt = Details.
6. **Details** des gewählten Punkts.

Die anderen Schaltflächen: **+** und **−** vergrößern und verkleinern, **⌖** zeigt den ganzen Weg, **⌂** kehrt zur Startansicht zurück, **◯** zeigt die ganze Welt. Mit der Maus verschieben, mit dem Mausrad zoomen.

Für Städte und Organisationen braucht es die DB-IP-Datenbank (siehe [Einstellungen](#18-einstellungen)); auch die detaillierte Karte mit Küsten, Flüssen und Städtenamen wird in den Einstellungen heruntergeladen.

## 10. Graph

![Graph](08-graph.png)

1. **Die Legende**: die E-Mail in der Mitte, der Weg der Server in Orange, verdächtige Elemente in Rot. Doppelklick auf einen Knoten = seine Verbindungen öffnen oder schließen.
2. **Die Schaltflächen**: ⧉ löst den Graphen in ein Fenster, **+** und **−** zoomen, ⌂ passt die Ansicht an, ⟳ berechnet die Anordnung neu.
3. **Layout**: **Organisch**, **Kreisförmig**, **Hierarchisch** (Standard) und **Raster**. **Kreuzungen reduzieren** ordnet die Knoten so, dass sich weniger Linien kreuzen.
4. **Details** des gewählten Knotens.

Der Graph verbindet die E-Mail mit den Servern, den Domains (Absender, Antwort an, Return-Path), den Links und den Anhängen: Man sieht sofort, was sie gemeinsam haben und wohin alles zeigt.

## 11. Authentifizierung

![Authentifizierung](09-auth.png)

1. **SPF**: War der zustellende Server von der Domain des Umschlags (Return-Path) autorisiert?
2. **DKIM**: die kryptografischen Signaturen der Domain, mit Algorithmus, signierten Headern und Prüfung der Signatur.
3. **DMARC**: was die Domain des sichtbaren Absenders (Von) verlangt, wenn SPF und DKIM scheitern, und ob die Domains übereinstimmen.
4. **ARC**: die Authentifizierungskette der weiterleitenden Server (Mailinglisten, automatische Weiterleitungen).

Weiter unten stehen die **Urteile der Server auf dem Weg** (Authentication-Results). Offline werden SPF, DKIM und DMARC nicht wirklich geprüft: Schalten Sie **DNS-Anfragen (online)** ein und drücken Sie F5.

## 12. Header

![Header](10-headers.png)

1. **Name** des Headers. Die für die Analyse wichtigen sind farbig.
2. **Wert**, bereits dekodiert (auch Betreffzeilen mit Umlauten und Emoji).
3. **Header filtern** zeigt nur die Header, die den eingegebenen Text enthalten.
4. **Vollständige Quelle** öffnet die Originalnachricht, wie sie ist.
5. **Details** des gewählten Headers in voller Länge.

## 13. Links

![Links](11-links.png)

1. **URL** des Ziels. Links hinter Weiterleitungen und Trackern werden „aufgerollt“, um zu zeigen, wohin sie wirklich führen.
2. **Sichtbarer Text**: was die Empfängerin oder der Empfänger liest. Zeigt er eine andere Adresse als die echte URL, ist das ein starkes Phishing-Zeichen.
3. **Hinweise**: unverschlüsselte Links, eine IP statt des Namens, Domains, die Marken nachahmen, gekürzte URLs…
4. **Kopieren**, **VirusTotal ↗** und **urlscan ↗** kopieren den Link oder öffnen seine Seite beim Dienst. Der Link selbst wird nie geöffnet.
5. **Details** des gewählten Links.

## 14. Anhänge

![Anhänge](12-attachments.png)

1. **Name**, wie ihn die E-Mail angibt.
2. **Echter Typ**, aus dem Inhalt der Datei gelesen: Ein `.pdf.exe` wird als Windows-Programm erkannt.
3. **SHA-256**: der Fingerabdruck der Datei, zum Nachschlagen bei Antivirus-Diensten.
4. **MalwareBazaar ↗** und **VirusTotal ↗** suchen den Fingerabdruck beim Dienst (die Datei wird nicht gesendet).
5. **Speichern…** speichert den gewählten Anhang. Gefährliche Anhänge erhalten eine entschärfte Endung (`_`) und starten so nicht per Doppelklick.
6. **Details**: Größe, angegebener und echter Typ, Hashes MD5, SHA-1 und SHA-256.

## 15. Tiefenanalyse

![Tiefenanalyse](13-deep.png)

1. **Anhänge im Detail**: Office-Makros, JavaScript und Aktionen in PDFs, QR-Codes in Bildern und PDFs, verschachtelte und passwortgeschützte Archive.
2. **DKIM-Signaturen und ARC-Kette**: wer was mit welchem Schlüssel signiert hat und ob die Signatur abgelaufen ist.
3. **Zeitablauf**: alle Daten der E-Mail der Reihe nach, mit Zeitzone und Verzögerungen. Daten in der Zukunft oder rückwärts deuten auf gefälschte Header.
4. **Alter der Domains und Zertifikate**: wann die Domains registriert wurden und wie viele Tage vor dem Versand (dazu braucht es die externen Dienste). Eine wenige Tage alte Domain ist ein starkes Zeichen.

Weiter unten: **Domains und Absender, die** bekannte Marken oder die zu schützenden Domains **nachahmen** (vertauschte Buchstaben, Zeichen aus anderen Alphabeten), im HTML versteckte Links, Formulare, die Daten senden, genutzte Netze und Hoster, der Aufbau der Nachricht (gefälschte Header, fehlerhaftes MIME) und das Versandprogramm.

## 16. Externe Dienste

**Dienste abfragen** (oder **Jetzt abfragen** im Tab) holt Informationen zu Domains, IPs, URLs und Hashes der E-Mail. An die Dienste gehen **nur diese Indikatoren, nie der Inhalt der E-Mail**.

![Externe Dienste](14-intel.png)

1. **Indikator**: Domain, IP, URL oder Hash.
2. **Dienst**: RDAP (Alter der Domain), DNSBL (Sperrlisten), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Ergebnis**: bösartig, verdächtig, sauber oder unbekannt.
4. **Resultat**: die Zusammenfassung der Antwort. Doppelklick = öffnet die Seite des Dienstes.
5. **Jetzt abfragen** wiederholt die Abfrage.

Ohne Schlüssel funktionieren nur die kostenlosen Dienste ohne Registrierung (RDAP, DNSBL, urlscan, OTX). Kostenlose API-Schlüssel tragen Sie unter [Einstellungen](#18-einstellungen) ein. Die Ergebnisse fügen Indikatoren hinzu und können die Gefährlichkeit erhöhen.

## 17. DNS

![DNS](15-dns.png)

1. **DNS der Domains**: die SPF-, DMARC- und MX-Einträge und die IPs der Domains der E-Mail und der Links, dazu die Liste der ausgeführten Anfragen.
2. Die Anfragen starten nur, wenn **DNS-Anfragen (online)** eingeschaltet ist. DNS-Server und Timeout wählen Sie in den Einstellungen.

## 18. Einstellungen

![Einstellungen](16-config.png)

1. **Städte- und ASN-Datenbanken der IPs · DB-IP Lite**: Ohne sie bleibt die Karte leer. **Herunterladen / aktualisieren** lädt sie herunter (etwa 70 MB, kostenlos), **.mmdb-Datei wählen…** nutzt eine vorhandene Datei.
2. **Vektorkarte · Stadtebene**: **Karte herunterladen** installiert Küsten, Grenzen, Flüsse und Städtenamen.
3. **Dunkle Karte** ändert die Farben der Karte.
4. **Reputationslisten**: Tor-Knoten, Tracker, Malware, Cloud-Bereiche und Public Suffix List. **Listen herunterladen / aktualisieren** aktualisiert sie.
5. **DNS und Netzwerk**: DNS-Server, Timeout, Standort von ip-api.com, wenn die Datenbank fehlt, Dienste ohne Schlüssel und die **zu schützenden Domains** (Ihre Domains: EmailSnex meldet, wer sie nachahmt). **Speichern** bestätigt.

Jeder Download startet erst, wenn Sie die Schaltfläche drücken, und stoppt mit **Abbrechen**. **Datenordner öffnen** und **Exportordner** öffnen die Ordner.

![Einstellungen, zweiter Teil](17-config-2.png)

1. **Externe Dienste · API-Schlüssel**: **Registrieren ↗** öffnet die Seite, um das kostenlose Konto anzulegen, **API-Schlüssel ↗** die Seite, auf der Sie den Schlüssel kopieren.
2. **Schlüssel speichern** speichert sie in `config.json`. Geben Sie diese Datei nicht weiter.
3. **Sprache · Language**: die Sprache der Oberfläche.
4. **Nutzungsbedingungen** zeigt sie erneut an.
5. **Nach Updates suchen** prüft, nur wenn Sie es drücken, ob es eine neue Version gibt. Es wird nichts heruntergeladen.

## 19. Berichte und Exporte

Alle Dateien landen im Export-Ordner, mit dem Namen der E-Mail und dem Datum.

- **Bericht erstellen** erstellt den Bericht der geöffneten E-Mail als zwei Dateien mit gleichem Namen, HTML und PDF, und öffnet den Berichtsordner. Das PDF wird mit Edge oder Chrome gedruckt; ohne Browser entsteht nur das HTML.
- **JSON exportieren**: alle Daten der Analyse, zur Verwendung in anderen Programmen.
- **IOCs exportieren (STIX · MISP)**: die Indikatoren (Domains, IPs, URLs, Hashes, Adressen) in den Standardformaten STIX 2.1 und MISP, zum Import in eine Threat-Intelligence-Plattform.
- **Anhänge speichern…**: speichert alle Anhänge in einem Ordner; gefährliche erhalten eine entschärfte Endung (`_`).
- **Export-Ordner öffnen** öffnet den Ordner.

Die Hashes der E-Mail-Datei (MD5, SHA-1, SHA-256) stehen auch im HTML- und PDF-Bericht (Zeile **Datei-Hash**), im JSON (Abschnitt `file`) und in den STIX- und MISP-IOCs als *file*-Objekt mit dem Namen der E-Mail: So bleibt der Bericht mit der Originaldatei verknüpft.

## 20. Mehrere E-Mails vergleichen

**E-Mails vergleichen…** fordert Sie auf, mindestens zwei E-Mails (oder eine `.mbox`-Datei) zu wählen. EmailSnex analysiert alle und sucht ihre Gemeinsamkeiten.

![Vergleich](19-compare.png)

1. **Die verglichenen E-Mails**, nummeriert, mit Stufe, Betreff und Absender.
2. **Gruppen**: die E-Mails, die wahrscheinlich zur selben Kampagne gehören.
3. **Gemeinsame Elemente**: Absender, Server, IPs, Links, Anhänge, fast gleicher Text, Formulare, Reihenfolge der Header, gefälschte Header… mit den Nummern der E-Mails, die sie teilen.
4. **HTML-Bericht** öffnet den Bericht des Vergleichs, gespeichert im Export-Ordner.
5. **MISP exportieren** und **STIX exportieren** exportieren die Indikatoren aller E-Mails.

## 21. Das Handbuch

**Handbuch** oben (oder F1) öffnet dieses Fenster.

![Handbuch](21-manual.png)

1. **Im Handbuch suchen** (Strg+F): Enter springt zum nächsten Treffer, Umschalt+Enter zum vorherigen; ▼ und ▲ tun dasselbe.
2. **Inhalt**: Klicken Sie auf ein Kapitel, um dorthin zu springen.
3. Die Treffer sind hervorgehoben, der aktuelle in Gelb.

Ein Klick auf ein Bild öffnet es in voller Größe. Esc leert die Suche und schließt, erneut gedrückt, das Fenster.

## 22. Informationen und Lizenzen

Öffnet sich über den Link **Informationen und Lizenzen** unten rechts.

![Informationen und Lizenzen](20-about.png)

Zeigt Version, Autor und Lizenz (GNU GPL v3), die Daten und Komponenten von Dritten mit ihren Lizenzen, die **Nutzungsbedingungen** und den vollständigen Text der Lizenzen.

Die Lizenz ist die GPL v3 mit einer **zusätzlichen Namensnennungsbedingung** (Abschnitt 7 der GPLv3): Wer EmailSnex weitergibt, verändert oder nicht, muss den Namen des Autors und die Copyright-Hinweise beibehalten, und veränderte Versionen müssen als solche gekennzeichnet werden. Die Schaltfläche **NOTICE** zeigt den vollständigen Text dieser Bedingungen, **Alle Lizenzen** öffnet die Liste der Bibliotheken, Daten und Dienste von Dritten.

## 23. Tipps und häufige Probleme

- **Verwenden Sie die Originaldatei.** Eine weitergeleitete E-Mail verliert die Header des Absenders.
- **Vom Absender geschriebene Header können erfunden sein.** Verlässlich sind nur die `Received`-Header, die die empfangenden Server oben in der Nachricht hinzufügen.
- **Die Karte ist leer.** Die Städtedatenbank fehlt: Laden Sie sie in den Einstellungen herunter.
- **SPF, DKIM und DMARC zeigen „—“.** Sie sind offline: Schalten Sie **DNS-Anfragen (online)** ein und drücken Sie F5.
- **Manche Server haben keine IP.** Die Meldung unter Details erklärt warum: Der Server hat seine Adresse nicht geschrieben, einen internen Namen im Netz des Providers verwendet, oder der Name existiert im öffentlichen DNS nicht.
- **Das PDF wird nicht erstellt.** Edge oder Chrome muss installiert sein: Der HTML-Bericht bleibt trotzdem und lässt sich im Browser als PDF drucken.
- **Eine niedrige Punktzahl garantiert nichts.** Seien Sie bei Links, Anhängen und ungewöhnlichen Bitten immer misstrauisch, vor allem wenn es um Geld oder Passwörter geht.
