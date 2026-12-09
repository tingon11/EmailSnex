# EmailSnex — Gebruikershandleiding

## Waarvoor dient het

EmailSnex dient om **het risico van een e-mail te beoordelen**. Als je een bericht krijgt dat niet goed voelt (een bank die vraagt je wachtwoord te bevestigen, een pakketdienst die om een kleine betaling vraagt, een onverwachte factuur als bijlage), helpt EmailSnex je om, voordat je klikt of antwoordt, te weten of het phishing, oplichting of een echt bericht is.

Je geeft het het e-mailbestand en je krijgt:

- een **risiconiveau van 0 tot 5**, van ‘geen signaal’ tot ‘gevaarlijk’ (zie [De gevarenschaal](#5-de-gevarenschaal));
- de **redenen** voor het oordeel, dus de gevonden indicatoren, elk met uitleg;
- het **bewijs**: waar de e-mail vandaan kwam, wie hem echt verstuurde, waar de links heen gaan, wat de bijlagen bevatten;
- een **rapport** in HTML en PDF om te bewaren of door te sturen naar wie de beveiliging regelt.

Het is bedoeld voor zowel leken die een duidelijk antwoord willen als voor mensen die beroepsmatig e-mails analyseren.

EmailSnex analyseert een verdachte e-mail en vertelt je hoe gevaarlijk die is en waarom. Het reconstrueert de route tussen de servers, controleert de authenticatie (SPF, DKIM, DMARC, ARC), onderzoekt links en bijlagen en zet alles op een kaart en in een graaf. Het werkt **alleen-lezen**: het bestand wordt niet gewijzigd, links worden niet geopend en bijlagen worden nooit uitgevoerd.

De oranje nummers op de afbeeldingen horen bij de genummerde lijsten in de tekst.

## Inhoud

1. [Voordat je begint](#1-voordat-je-begint)
2. [Eerste start: taal en gebruiksvoorwaarden](#2-eerste-start-taal-en-gebruiksvoorwaarden)
3. [Het hoofdvenster](#3-het-hoofdvenster)
4. [Een e-mail openen](#4-een-e-mail-openen)
5. [De gevarenschaal](#5-de-gevarenschaal)
6. [Overzicht](#6-overzicht)
7. [Indicatoren](#7-indicatoren)
8. [Route](#8-route)
9. [Kaart](#9-kaart)
10. [Graaf](#10-graaf)
11. [Authenticatie](#11-authenticatie)
12. [Headers](#12-headers)
13. [Links](#13-links)
14. [Bijlagen](#14-bijlagen)
15. [Diepgaand](#15-diepgaand)
16. [Externe diensten](#16-externe-diensten)
17. [DNS](#17-dns)
18. [Instellingen](#18-instellingen)
19. [Rapporten en exports](#19-rapporten-en-exports)
20. [Meerdere e-mails vergelijken](#20-meerdere-e-mails-vergelijken)
21. [De handleiding](#21-de-handleiding)
22. [Informatie en licenties](#22-informatie-en-licenties)
23. [Tips en veelvoorkomende problemen](#23-tips-en-veelvoorkomende-problemen)

---

## 1. Voordat je begint

EmailSnex werkt op Windows 10 en 11 en installeert niets in het systeem.

Formaten die je kunt openen:

- `.eml` (het standaardformaat, dat bijna elk mailprogramma kan opslaan);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (archief met meerdere berichten: je kiest welk bericht je analyseert);
- `.zip` met een e-mail erin;
- `.txt` met alleen de headers.

Gebruik voor een volledige analyse het **originele bestand**: een doorgestuurde e-mail verliest de headers van de afzender en toont alleen je eigen server.

Met de schakelaars uit is de analyse **volledig offline**: er verlaat geen enkel verzoek de pc. De online functies (DNS en externe diensten) starten alleen als je ze aanzet.

## 2. Eerste start: taal en gebruiksvoorwaarden

De eerste keer verschijnt een venster dat je niet kunt sluiten of achter andere vensters kunt zetten.

![Taalkeuze](01-language.png)

1. **Kies de taal**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά of Shqip. Je kunt die later wijzigen bij Instellingen.

![Gebruiksvoorwaarden](02-terms.png)

1. **Lees de gebruiksvoorwaarden** in de gekozen taal.
2. **Ik accepteer** wordt pas actief als je de tekst tot het einde hebt gescrold.
3. **Ik weiger** sluit het programma.

De acceptatie wordt opgeslagen: het venster komt alleen terug als de voorwaarden een nieuwe versie krijgen. Je kunt de voorwaarden opnieuw lezen bij Instellingen en bij [Informatie en licenties](#22-informatie-en-licenties).

## 3. Het hoofdvenster

![Hoofdvenster](03-main.png)

1. **E-mail openen…** (Ctrl+O) kiest het bestand om te analyseren. Zie [Een e-mail openen](#4-een-e-mail-openen).
2. **Headers plakken…** analyseert headers die uit je mailprogramma zijn gekopieerd, zonder bestand.
3. **Opnieuw analyseren** (F5) herhaalt de analyse van hetzelfde bestand, bijvoorbeeld nadat je de DNS-query's hebt aangezet.
4. **E-mails vergelijken…** zoekt wat meerdere e-mails gemeen hebben. Zie [Meerdere e-mails vergelijken](#20-meerdere-e-mails-vergelijken).
5. **Diensten raadplegen** stuurt domeinen, IP's, URL's en hashes naar de externe diensten (nooit de inhoud van de e-mail). Eronder staat welke diensten actief zijn. Zie [Externe diensten](#16-externe-diensten).
6. **Gegevens**: **Rapport maken**, **JSON exporteren**, **IOC's exporteren (STIX · MISP)**, **Bijlagen opslaan…** en **Exportmap openen**. Zie [Rapporten en exports](#19-rapporten-en-exports).
7. **Opties**: **DNS-query's (online)** controleert SPF, DKIM en DMARC echt en zoekt de namen van de servers op; **Externe diensten automatisch** raadpleegt de diensten bij elke geopende e-mail.
8. **Status**: het resultaat van SPF, DKIM, DMARC, ARC en het gevaar, altijd zichtbaar.
9. De naam van de geopende e-mail. De knop 📂 opent een ander bestand.
10. **Handleiding** (F1) opent deze handleiding.
11. **OFFLINE** of **ONLINE · DNS**, en het oordeel met de punten.
12. De kaarten bovenaan vatten de e-mail samen: **Gevaar**, **SPF · DKIM · DMARC**, **Stappen** (doorlopen servers), **Bezorgtijd**, **Indicatoren** en **Links · bijlagen**.
13. De tabbladen van de analyse: Instellingen, Overzicht, Indicatoren, Route, Kaart, Graaf, Authenticatie, Headers, Links, Bijlagen, Diepgaand, Diensten en DNS. Het getal naast de naam zegt hoeveel items het bevat.
14. **Details**: alles wat bekend is over de geselecteerde rij in een tabel, het punt op de kaart of het knooppunt in de graaf.
15. **Log**: wat het programma stap voor stap heeft gedaan, met fouten in het rood.
16. De balk onderaan toont het laatste bericht. Rechts staan de sneltoetsen en de link **Informatie en licenties**.

Elke nieuwe e-mail of vergelijking maakt alle schermen met de vorige gegevens leeg.

## 4. Een e-mail openen

- **E-mail openen…** (Ctrl+O): kies een `.eml`-, `.msg`-, `.emlx`-, `.mbox`-, `.zip`- of `.txt`-bestand. Bij een `.mbox` verschijnt de lijst met berichten; met de knop **Ander bericht uit de mbox** kies je daarna een ander bericht.
- Je kunt een bestand ook openen door het op het pictogram van EmailSnex te slepen.
- **Headers plakken…** opent een venster waarin je de headers (of het hele bericht) plakt:

![Headers plakken](18-paste.png)

1. Waar je de headers vindt: in Gmail ⋮ → **Origineel weergeven**; in Outlook **Bestand → Eigenschappen → Internetkoppen**; in Outlook op het web ⋯ → **Weergave → Berichtdetails weergeven**.
2. Plak de tekst hier.
3. **Analyseren** start de analyse.
4. **Annuleren** sluit het venster.

Zonder de inhoud van het bericht ontbreken links en bijlagen: route, authenticatie en headers worden toch geanalyseerd.

## 5. De gevarenschaal

Elke gevonden indicator is een aantal punten waard. Het totaal geeft het niveau van 0 tot 5:

| Niveau | Punten | Betekenis |
|---|---|---|
| 0 | 0 | geen signaal |
| 1 | 1–2 | enkele ongewone details |
| 2 | 3–4 | goed bekijken |
| 3 | 5–7 | verdacht |
| 4 | 8–11 | zeer verdacht |
| 5 | 12 of meer | gevaarlijk |

Geldige SPF, DKIM en DMARC zeggen alleen dat de e-mail echt door het afzenderdomein is verstuurd, niet dat dat domein betrouwbaar is. Veel phishingmails gebruiken domeinen die een paar dagen eerder zijn gekocht en correct zijn geauthenticeerd: daarom tellen ook de leeftijd van de domeinen, namen die bekende merken nabootsen, links en bijlagen mee.

Een lage score garandeert niet dat de e-mail veilig is.

## 6. Overzicht

![Overzicht](04-summary.png)

1. **Het oordeel**: niveau, punten en aantal indicatoren. Daaronder staan de ernstigste indicatoren.
2. **De schaal** voor het niveau, met het niveau van deze e-mail gemarkeerd.
3. **Afzender en ontvangers**: onderwerp, afzender (Van), ontvangers, Antwoord aan, Return-Path, datum, Message-ID en het programma waarmee is verzonden.
4. Waarden in oranje zijn **verdacht**: hier zouden de antwoorden naar een ander Gmail-adres gaan dan dat van de afzender.
5. **Authenticatie**: de samenvatting van SPF, DKIM, DMARC en ARC. Verder naar beneden staan de **route** tussen de servers en de **inhoud** (tekst, HTML, links, bijlagen).

Onderaan de samenvatting, in het deel **File**, staan naam, formaat, grootte en pad van het bestand en de **hashes MD5, SHA-1 en SHA-256**. Ze worden berekend over het bestand precies zoals het op schijf staat, vóór elke bewerking, en dienen als **chain of custody** (bewijsketen): wie de hash van hetzelfde bestand opnieuw berekent (bijvoorbeeld met `certutil -hashfile bestand.eml SHA256` in Windows) moet dezelfde waarde krijgen. Zo kun je aantonen dat het geanalyseerde bestand precies het ontvangen bestand is en niet is gewijzigd. Bij .msg-, .mbox- en .zip-bestanden staat er ook de **SHA-256 van het bericht** dat echt uit het bestand is gehaald en geanalyseerd.

## 7. Indicatoren

![Indicatoren](05-indicators.png)

1. **Punten**: hoeveel de indicator meetelt voor het gevaar.
2. **Categorie**: Identiteit, Route, Authenticatie, Inhoud, Bijlagen of Externe diensten.
3. **Indicator**: wat er gevonden is, in gewone woorden.
4. **Detail**: het bewijs (de header, de link, de hash…).
5. **Details**: selecteer een rij om de volledige uitleg te lezen.

De indicatoren zijn gesorteerd van ernstig naar minder ernstig. De kleur van de rij volgt de gevarenschaal.

## 8. Route

![Route](06-route.png)

1. **#**: de volgorde van de stappen, van afzender naar ontvanger.
2. **IP** van de server die de e-mail aan de volgende stap heeft doorgegeven.
3. **Positie** en **Org / ASN**: stad, land en organisatie die het IP beheert.
4. **Vertraging** ten opzichte van de vorige stap. Een negatieve vertraging betekent een verkeerde klok of een vervalste header.
5. **Details** van de geselecteerde stap: opgegeven naam (HELO), reverse DNS, reputatie van het IP, protocol, TLS-versleuteling en de originele tekst van de `Received`-header.

Dubbelklikken op een rij opent de kaart. In de headers lees je de route van onder naar boven: EmailSnex zet die al in de juiste volgorde.

## 9. Kaart

![Kaart](07-map.png)

1. **De legenda**: servers van de route, ontvanger, IP's van de links en andere IP's uit de headers, in de kleuren van de gevarenschaal.
2. **De route van de e-mail** is de oranje lijn. De knop bovenaan met het domein van de afzender verbergt en toont die weer.
3. **⧉** maakt de kaart los in een apart venster (handig met twee schermen). **Weer vastzetten** zet hem terug.
4. **◐** kleurt de doorlopen landen.
5. **Een server**: het nummer is de stap, de kleur het gevaar. Klik op het punt = details.
6. **Details** van het geselecteerde punt.

De andere knoppen: **+** en **−** zoomen in en uit, **⌖** toont de hele route, **⌂** gaat terug naar de beginweergave, **◯** toont de hele wereld. Slepen met de muis, zoomen met het wieltje.

Voor steden en organisaties is de DB-IP-database nodig (zie [Instellingen](#18-instellingen)); ook de gedetailleerde kaart met kusten, rivieren en plaatsnamen download je bij Instellingen.

## 10. Graaf

![Graaf](08-graph.png)

1. **De legenda**: de e-mail in het midden, de route van de servers in oranje, verdachte onderdelen in rood. Dubbelklik op een knooppunt = de verbindingen ervan openen of sluiten.
2. **De knoppen**: ⧉ maakt de graaf los in een venster, **+** en **−** zoomen, ⌂ past de weergave aan, ⟳ berekent de indeling opnieuw.
3. **Indeling**: **Organisch**, **Cirkelvormig**, **Hiërarchisch** (standaard) en **Raster**. **Kruisingen verminderen** herschikt de knooppunten zodat minder lijnen elkaar kruisen.
4. **Details** van het geselecteerde knooppunt.

De graaf verbindt de e-mail met de servers, de domeinen (afzender, Antwoord aan, Return-Path), de links en de bijlagen: je ziet meteen wat ze gemeen hebben en waar alles naartoe wijst.

## 11. Authenticatie

![Authenticatie](09-auth.png)

1. **SPF**: was de server die de e-mail afleverde gemachtigd door het domein van de envelop (Return-Path)?
2. **DKIM**: de cryptografische handtekeningen van het domein, met het algoritme, de ondertekende headers en de controle van de handtekening.
3. **DMARC**: wat het domein van de zichtbare afzender (Van) vraagt als SPF en DKIM falen, en of de domeinen op één lijn liggen.
4. **ARC**: de authenticatieketen van doorstuurservers (mailinglijsten, automatisch doorsturen).

Verder naar beneden staan de **oordelen van de servers onderweg** (Authentication-Results). Offline worden SPF, DKIM en DMARC niet echt gecontroleerd: zet **DNS-query's (online)** aan en druk op F5.

## 12. Headers

![Headers](10-headers.png)

1. **Naam** van de header. De headers die belangrijk zijn voor de analyse staan in kleur.
2. **Waarde**, al gedecodeerd (ook onderwerpen met accenten en emoji).
3. **Headers filteren** toont alleen de headers met de getypte tekst.
4. **Volledige bron** opent het originele bericht zoals het is.
5. **Details** van de geselecteerde header, volledig.

## 13. Links

![Links](11-links.png)

1. **URL** van de bestemming. Links achter omleidingen en trackers worden "uitgerold" om te tonen waar ze echt heen gaan.
2. **Zichtbare tekst**: wat de ontvanger leest. Toont die een ander adres dan de echte URL, dan is dat een sterk teken van phishing.
3. **Notities**: onversleutelde links, een IP in plaats van de naam, domeinen die merken nabootsen, verkorte URL's…
4. **Kopiëren**, **VirusTotal ↗** en **urlscan ↗** kopiëren de link of openen de pagina ervan bij de dienst. De link zelf wordt nooit geopend.
5. **Details** van de geselecteerde link.

## 14. Bijlagen

![Bijlagen](12-attachments.png)

1. **Naam** zoals de e-mail die opgeeft.
2. **Echt type**, gelezen uit de inhoud van het bestand: een `.pdf.exe` wordt herkend als Windows-programma.
3. **SHA-256**: de vingerafdruk van het bestand, om op te zoeken bij antivirusdiensten.
4. **MalwareBazaar ↗** en **VirusTotal ↗** zoeken de vingerafdruk op bij de dienst (het bestand wordt niet verzonden).
5. **Opslaan…** slaat de geselecteerde bijlage op. Gevaarlijke bijlagen krijgen een onschadelijke extensie (`_`), zodat ze niet starten met een dubbelklik.
6. **Details**: grootte, opgegeven en echt type, hashes MD5, SHA-1 en SHA-256.

## 15. Diepgaand

![Diepgaand](13-deep.png)

1. **Bijlagen in detail**: Office-macro's, JavaScript en acties in pdf's, QR-codes in afbeeldingen en pdf's, geneste en met wachtwoord beveiligde archieven.
2. **DKIM-handtekeningen en ARC-keten**: wie wat heeft ondertekend, met welke sleutel, en of de handtekening is verlopen.
3. **Tijdlijn**: alle datums van de e-mail op volgorde, met tijdzone en vertragingen. Datums in de toekomst of die teruglopen wijzen op vervalste headers.
4. **Leeftijd van domeinen en certificaten**: wanneer de domeinen zijn geregistreerd en hoeveel dagen voor verzending (hiervoor zijn de externe diensten nodig). Een domein van een paar dagen oud is een sterk signaal.

Verder naar beneden: **domeinen en afzenders die** bekende merken of de te beschermen domeinen **nabootsen** (verwisselde letters, tekens uit andere alfabetten), verborgen links in de HTML, formulieren die gegevens versturen, gebruikte netwerken en hosting, de opbouw van het bericht (vervalste headers, misvormde MIME) en het verzendprogramma.

## 16. Externe diensten

**Diensten raadplegen** (of **Nu raadplegen** in het tabblad) vraagt informatie op over de domeinen, IP's, URL's en hashes van de e-mail. Naar de diensten gaan **alleen deze indicatoren, nooit de inhoud van de e-mail**.

![Externe diensten](14-intel.png)

1. **Indicator**: domein, IP, URL of hash.
2. **Dienst**: RDAP (leeftijd van het domein), DNSBL (zwarte lijsten), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Uitkomst**: kwaadaardig, verdacht, schoon of onbekend.
4. **Resultaat**: de samenvatting van het antwoord. Dubbelklik = opent de pagina van de dienst.
5. **Nu raadplegen** herhaalt de raadpleging.

Zonder sleutels werken alleen de gratis diensten zonder registratie (RDAP, DNSBL, urlscan, OTX). Gratis API-sleutels vul je in bij [Instellingen](#18-instellingen). De resultaten voegen indicatoren toe en kunnen het gevaar verhogen.

## 17. DNS

![DNS](15-dns.png)

1. **DNS van de domeinen**: de SPF-, DMARC- en MX-records en de IP's van de domeinen van de e-mail en de links, plus de lijst met uitgevoerde query's.
2. De query's starten alleen als **DNS-query's (online)** aan staat. De DNS-server en de time-out kies je bij Instellingen.

## 18. Instellingen

![Instellingen](16-config.png)

1. **Steden- en ASN-databases van de IP's · DB-IP Lite**: zonder deze blijft de kaart leeg. **Downloaden / bijwerken** downloadt ze (ongeveer 70 MB, gratis), **.mmdb-bestand kiezen…** gebruikt een bestand dat je al hebt.
2. **Vectorkaart · stadsniveau**: **Kaart downloaden** installeert kusten, grenzen, rivieren en plaatsnamen.
3. **Donkere kaart** verandert de kleuren van de kaart.
4. **Reputatielijsten**: Tor-knooppunten, trackers, malware, cloudbereiken en Public Suffix List. **Lijsten downloaden / bijwerken** werkt ze bij.
5. **DNS en netwerk**: DNS-server, time-out, locatie via ip-api.com als de database ontbreekt, diensten zonder sleutel en de **te beschermen domeinen** (je eigen domeinen: EmailSnex meldt wie ze nabootst). **Opslaan** bevestigt.

Elke download start pas als je op de knop drukt en stopt met **Afbreken**. **Gegevensmap openen** en **Exportmap** openen de mappen.

![Instellingen, tweede deel](17-config-2.png)

1. **Externe diensten · API-sleutels**: **Registreren ↗** opent de pagina om het gratis account te maken, **API-sleutel ↗** de pagina waar je de sleutel kopieert.
2. **Sleutels opslaan** slaat ze op in `config.json`. Deel dat bestand niet.
3. **Taal · Language**: de taal van de interface.
4. **Gebruiksvoorwaarden** toont ze opnieuw.
5. **Controleren op updates** kijkt, alleen als je erop drukt, of er een nieuwe versie is. Er wordt niets gedownload.

## 19. Rapporten en exports

Alle bestanden komen in de exportmap, met de naam van de e-mail en de datum.

- **Rapport maken** maakt het rapport van de geopende e-mail als twee bestanden met dezelfde naam, HTML en PDF, en opent de rapportenmap. De PDF wordt afgedrukt met Edge of Chrome; zonder browser wordt alleen de HTML gemaakt.
- **JSON exporteren**: alle gegevens van de analyse, voor gebruik in andere programma's.
- **IOC's exporteren (STIX · MISP)**: de indicatoren (domeinen, IP's, URL's, hashes, adressen) in de standaardformaten STIX 2.1 en MISP, om te importeren in een threat-intelligenceplatform.
- **Bijlagen opslaan…**: slaat alle bijlagen op in een map; gevaarlijke krijgen een onschadelijke extensie (`_`).
- **Exportmap openen** opent de map.

De hashes van het e-mailbestand (MD5, SHA-1, SHA-256) staan ook in het HTML- en pdf-rapport (regel **Bestandshash**), in de JSON (sectie `file`) en in de STIX- en MISP-IOC's, als *file*-object met de naam van de e-mail: zo blijft het rapport gekoppeld aan het originele bestand.

## 20. Meerdere e-mails vergelijken

**E-mails vergelijken…** vraagt je minstens twee e-mails (of een `.mbox`-bestand) te kiezen. EmailSnex analyseert ze allemaal en zoekt wat ze gemeen hebben.

![Vergelijking](19-compare.png)

1. **De vergeleken e-mails**, genummerd, met niveau, onderwerp en afzender.
2. **Groepen**: de e-mails die waarschijnlijk bij dezelfde campagne horen.
3. **Gemeenschappelijke elementen**: afzenders, servers, IP's, links, bijlagen, bijna gelijke tekst, formulieren, volgorde van de headers, vervalste headers… met de nummers van de e-mails die ze delen.
4. **HTML-rapport** opent het rapport van de vergelijking, opgeslagen in de exportmap.
5. **MISP exporteren** en **STIX exporteren** exporteren de indicatoren van alle e-mails.

## 21. De handleiding

**Handleiding** bovenaan (of F1) opent dit venster.

![Handleiding](21-manual.png)

1. **Zoeken in de handleiding** (Ctrl+F): Enter gaat naar het volgende resultaat, Shift+Enter naar het vorige; ▼ en ▲ doen hetzelfde.
2. **Inhoud**: klik op een hoofdstuk om ernaartoe te gaan.
3. De zoekresultaten zijn gemarkeerd; het huidige in geel.

Een klik op een afbeelding opent die op ware grootte. Esc maakt de zoekopdracht leeg en sluit, nogmaals ingedrukt, het venster.

## 22. Informatie en licenties

Opent via de link **Informatie en licenties** rechtsonder.

![Informatie en licenties](20-about.png)

Toont de versie, de auteur en de licentie (GNU GPL v3), de gegevens en onderdelen van derden met hun licenties, de **Gebruiksvoorwaarden** en de volledige tekst van de licenties.

De licentie is de GPL v3 met een **aanvullende naamsvermeldingsvoorwaarde** (sectie 7 van de GPLv3): wie EmailSnex verspreidt, gewijzigd of niet, moet de naam van de auteur en de copyrightvermeldingen behouden, en gewijzigde versies moeten als zodanig worden aangeduid. De knop **NOTICE** toont de volledige tekst van deze voorwaarden, **Alle licenties** opent de lijst met bibliotheken, gegevens en diensten van derden.

## 23. Tips en veelvoorkomende problemen

- **Gebruik het originele bestand.** Een doorgestuurde e-mail verliest de headers van de afzender.
- **Headers die de afzender schrijft, kunnen verzonnen zijn.** Alleen de `Received`-headers die de ontvangende servers bovenaan het bericht toevoegen, zijn betrouwbaar.
- **De kaart is leeg.** De stedendatabase ontbreekt: download die bij Instellingen.
- **SPF, DKIM en DMARC tonen "—".** Je bent offline: zet **DNS-query's (online)** aan en druk op F5.
- **Sommige servers hebben geen IP.** Het bericht bij Details legt uit waarom: de server heeft zijn adres niet geschreven, een interne naam uit het netwerk van de provider gebruikt, of de naam bestaat niet in de openbare DNS.
- **De PDF wordt niet gemaakt.** Edge of Chrome moet geïnstalleerd zijn: het HTML-rapport blijft bestaan en kun je vanuit de browser als PDF afdrukken.
- **Een lage score garandeert niets.** Wees altijd wantrouwig bij links, bijlagen en ongewone verzoeken, vooral om geld of wachtwoorden.
