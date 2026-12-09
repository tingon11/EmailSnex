# EmailSnex — Manuali i përdorimit

## Për çfarë shërben

EmailSnex shërben për të **vlerësuar rrezikun e një emaili**. Kur merrni një mesazh që nuk ju bind (një bankë që kërkon të konfirmoni fjalëkalimin, një korrier që kërkon një pagesë të vogël, një faturë e papritur si bashkëngjitje), EmailSnex ju ndihmon të kuptoni, para se të klikoni ose të përgjigjeni, nëse është phishing, mashtrim apo mesazh i vërtetë.

I jepni skedarin e emailit dhe merrni:

- një **nivel rreziku nga 0 deri në 5**, nga «asnjë sinjal» deri në «i rrezikshëm» (shih [Shkalla e rrezikshmërisë](#5-shkalla-e-rrezikshmërisë));
- **arsyet** e vlerësimit, pra treguesit e gjetur, secili i shpjeguar;
- **provat**: nga u nis emaili, kush e dërgoi vërtet, ku çojnë lidhjet, çfarë përmbajnë bashkëngjitjet;
- një **raport** HTML dhe PDF për ta ruajtur ose për t'ia dërguar atij që merret me sigurinë.

Është menduar si për jo-ekspertët që duan një përgjigje të qartë, ashtu edhe për ata që analizojnë emaile për punë.

EmailSnex analizon një email të dyshimtë dhe ju tregon sa i rrezikshëm është dhe pse. Rindërton rrugën mes serverëve, kontrollon autentikimin (SPF, DKIM, DMARC, ARC), shqyrton lidhjet dhe bashkëngjitjet dhe i vendos të gjitha në një hartë dhe në një graf. Punon **vetëm për lexim**: skedari nuk ndryshohet, lidhjet nuk hapen dhe bashkëngjitjet nuk ekzekutohen kurrë.

Numrat portokalli në figura përputhen me listat e numëruara në tekst.

## Përmbajtja

1. [Para se të filloni](#1-para-se-të-filloni)
2. [Nisja e parë: gjuha dhe kushtet e përdorimit](#2-nisja-e-parë-gjuha-dhe-kushtet-e-përdorimit)
3. [Dritarja kryesore](#3-dritarja-kryesore)
4. [Hapja e një email-i](#4-hapja-e-një-email-i)
5. [Shkalla e rrezikshmërisë](#5-shkalla-e-rrezikshmërisë)
6. [Përmbledhje](#6-përmbledhje)
7. [Treguesit](#7-treguesit)
8. [Rruga](#8-rruga)
9. [Harta](#9-harta)
10. [Graf](#10-graf)
11. [Autentikimi](#11-autentikimi)
12. [Kokat](#12-kokat)
13. [Lidhjet](#13-lidhjet)
14. [Bashkëngjitjet](#14-bashkëngjitjet)
15. [Në thellësi](#15-në-thellësi)
16. [Shërbimet e jashtme](#16-shërbimet-e-jashtme)
17. [DNS](#17-dns)
18. [Cilësimet](#18-cilësimet)
19. [Raportet dhe eksportet](#19-raportet-dhe-eksportet)
20. [Krahasimi i disa email-eve](#20-krahasimi-i-disa-email-eve)
21. [Manuali](#21-manuali)
22. [Informacione dhe licenca](#22-informacione-dhe-licenca)
23. [Këshilla dhe probleme të shpeshta](#23-këshilla-dhe-probleme-të-shpeshta)

---

## 1. Para se të filloni

EmailSnex punon në Windows 10 dhe 11 dhe nuk instalon asgjë në sistem.

Formatet që mund të hapni:

- `.eml` (formati standard, që e ruajnë pothuajse të gjithë programet e postës);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (arkiv me shumë mesazhe: zgjidhni cilin të analizoni);
- `.zip` me një email brenda;
- `.txt` vetëm me kokat.

Për një analizë të plotë përdorni **skedarin origjinal**: një email i përcjellë humb kokat e dërguesit dhe tregon vetëm serverin tuaj.

Me çelësat të fikur analiza është **plotësisht offline**: asnjë kërkesë nuk del nga kompjuteri. Funksionet online (DNS dhe shërbimet e jashtme) nisin vetëm nëse i aktivizoni ju.

## 2. Nisja e parë: gjuha dhe kushtet e përdorimit

Herën e parë shfaqet një dritare që nuk mbyllet dhe nuk shkon pas të tjerave.

![Zgjedhja e gjuhës](01-language.png)

1. **Zgjidhni gjuhën**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά ose Shqip. Mund ta ndryshoni më vonë te Cilësimet.

![Kushtet e përdorimit](02-terms.png)

1. **Lexoni kushtet e përdorimit** në gjuhën e zgjedhur.
2. **Pranoj** aktivizohet vetëm pasi ta keni rrëshqitur tekstin deri në fund.
3. **Refuzoj** mbyll programin.

Pranimi ruhet: dritarja rishfaqet vetëm nëse kushtet ndryshojnë version. Kushtet mund t'i rilexoni te Cilësimet dhe te [Informacione dhe licenca](#22-informacione-dhe-licenca).

## 3. Dritarja kryesore

![Dritarja kryesore](03-main.png)

1. **Hap email…** (Ctrl+O) zgjedh skedarin për analizë. Shihni [Hapja e një email-i](#4-hapja-e-një-email-i).
2. **Ngjit kokat…** analizon kokat e kopjuara nga programi i postës, pa skedar.
3. **Rianalizo** (F5) përsërit analizën e të njëjtit skedar, për shembull pasi të keni ndezur pyetjet DNS.
4. **Krahaso email-e…** kërkon çfarë kanë të përbashkët disa email-e. Shihni [Krahasimi i disa email-eve](#20-krahasimi-i-disa-email-eve).
5. **Pyet shërbimet** dërgon domene, IP, URL dhe hash te shërbimet e jashtme (kurrë përmbajtjen e email-it). Poshtë shkruhet cilat shërbime janë aktive. Shihni [Shërbimet e jashtme](#16-shërbimet-e-jashtme).
6. **Të dhënat**: **Krijo raportin**, **Eksporto JSON**, **Eksporto IOC (STIX · MISP)**, **Ruaj bashkëngjitjet…** dhe **Hap dosjen e eksportit**. Shihni [Raportet dhe eksportet](#19-raportet-dhe-eksportet).
7. **Opsionet**: **Pyetje DNS (online)** verifikon vërtet SPF, DKIM dhe DMARC dhe gjen emrat e serverëve; **Shërbime të jashtme automatike** pyet shërbimet për çdo email që hapni.
8. **Gjendja**: rezultati i SPF, DKIM, DMARC, ARC dhe rrezikshmëria, gjithmonë të dukshme.
9. Emri i email-it të hapur. Butoni 📂 hap një skedar tjetër.
10. **Manuali** (F1) hap këtë manual.
11. **OFFLINE** ose **ONLINE · DNS**, dhe vendimi me pikët.
12. Kartat sipër e përmbledhin email-in: **Rrezikshmëria**, **SPF · DKIM · DMARC**, **Kalimet** (serverët e përshkuar), **Koha e dorëzimit**, **Treguesit** dhe **Lidhje · bashkëngjitje**.
13. Skedat e analizës: Cilësimet, Përmbledhje, Treguesit, Rruga, Harta, Graf, Autentikimi, Kokat, Lidhjet, Bashkëngjitjet, Në thellësi, Shërbimet dhe DNS. Numri pranë emrit tregon sa elemente përmban.
14. **Detajet**: gjithçka që dihet për rreshtin e zgjedhur në një tabelë, pikën në hartë ose nyjën e grafit.
15. **Log**: çfarë bëri programi hap pas hapi, me gabimet me të kuqe.
16. Shiriti poshtë tregon mesazhin e fundit. Djathtas janë shkurtoret e tastierës dhe lidhja **Informacione dhe licenca**.

Çdo email ose krahasim i ri pastron të gjitha ekranet nga të dhënat e mëparshme.

## 4. Hapja e një email-i

- **Hap email…** (Ctrl+O): zgjidhni një skedar `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` ose `.txt`. Me një `.mbox` shfaqet lista e mesazheve; butoni **Mesazh tjetër nga mbox** ju lejon pastaj të zgjidhni një tjetër.
- Mund ta hapni një skedar edhe duke e tërhequr mbi ikonën e EmailSnex.
- **Ngjit kokat…** hap një dritare ku ngjitni kokat (ose të gjithë mesazhin):

![Ngjit kokat](18-paste.png)

1. Ku gjenden kokat: në Gmail ⋮ → **Shfaq origjinalin**; në Outlook **File → Properties → Internet headers**; në Outlook në web ⋯ → **View → View message details**.
2. Ngjiteni tekstin këtu.
3. **Analizo** nis analizën.
4. **Anulo** mbyll dritaren.

Pa trupin e mesazhit mungojnë lidhjet dhe bashkëngjitjet: rruga, autentikimi dhe kokat analizohen gjithsesi.

## 5. Shkalla e rrezikshmërisë

Çdo tregues që gjendet vlen disa pikë. Shuma jep nivelin nga 0 deri në 5:

| Niveli | Pikë | Kuptimi |
|---|---|---|
| 0 | 0 | asnjë sinjal |
| 1 | 1–2 | ndonjë hollësi e pazakontë |
| 2 | 3–4 | duhet parë me kujdes |
| 3 | 5–7 | i dyshimtë |
| 4 | 8–11 | shumë i dyshimtë |
| 5 | 12 ose më shumë | i rrezikshëm |

SPF, DKIM dhe DMARC të vlefshme thonë vetëm se email-i u dërgua vërtet nga domeni i dërguesit, jo se ai domen është i besueshëm. Shumë email-e phishing përdorin domene të blera pak ditë më parë dhe të autentikuara saktë: prandaj llogariten edhe mosha e domeneve, emrat që imitojnë marka të njohura, lidhjet dhe bashkëngjitjet.

Një pikëzim i ulët nuk garanton që email-i është i sigurt.

## 6. Përmbledhje

![Përmbledhje](04-summary.png)

1. **Vendimi**: niveli, pikët dhe numri i treguesve. Poshtë janë treguesit më të rëndë.
2. **Shkalla** e përdorur për nivelin, me nivelin e këtij email-i të theksuar.
3. **Dërguesi dhe marrësit**: subjekti, dërguesi (Nga), marrësit, Përgjigju te, Return-Path, data, Message-ID dhe programi i përdorur për dërgimin.
4. Vlerat me portokalli janë **të dyshimta**: këtu përgjigjet do të shkonin te një adresë Gmail e ndryshme nga dërguesi.
5. **Autentikimi**: përmbledhja e SPF, DKIM, DMARC dhe ARC. Më poshtë janë **rruga** mes serverëve dhe **përmbajtja** (tekst, HTML, lidhje, bashkëngjitje).

Në fund të përmbledhjes, në pjesën **File**, janë emri, formati, madhësia dhe shtegu i skedarit dhe **hash-et MD5, SHA-1 dhe SHA-256**. Ato llogariten mbi skedarin ashtu siç është në disk, para çdo përpunimi, dhe shërbejnë si **zinxhir ruajtjeje i provave** (chain of custody): kushdo që rillogarit hash-in e të njëjtit skedar (për shembull me `certutil -hashfile skedari.eml SHA256` në Windows) duhet të marrë të njëjtën vlerë, kështu mund të provohet që skedari i analizuar është pikërisht ai i marrë dhe që nuk është ndryshuar. Për skedarët .msg, .mbox dhe .zip ka edhe **SHA-256 të mesazhit** që u nxor nga skedari dhe u analizua.

## 7. Treguesit

![Treguesit](05-indicators.png)

1. **Pikët**: sa peshon treguesi në rrezikshmëri.
2. **Kategoria**: Identiteti, Rruga, Autentikimi, Përmbajtja, Bashkëngjitjet ose Shërbimet e jashtme.
3. **Treguesi**: çfarë u gjet, me fjalë të thjeshta.
4. **Hollësia**: prova (koka, lidhja, hash-i…).
5. **Detajet**: zgjidhni një rresht për të lexuar shpjegimin e plotë.

Treguesit renditen nga më i rëndi. Ngjyra e rreshtit ndjek shkallën e rrezikshmërisë.

## 8. Rruga

![Rruga](06-route.png)

1. **#**: rendi i kalimeve, nga dërguesi te marrësi.
2. **IP** e serverit që ia dorëzoi email-in kalimit tjetër.
3. **Pozicioni** dhe **Org / ASN**: qyteti, shteti dhe organizata që menaxhon IP-në.
4. **Vonesa** krahasuar me kalimin e mëparshëm. Një vonesë negative do të thotë orë e gabuar ose kokë e falsifikuar.
5. **Detajet** e kalimit të zgjedhur: emri i deklaruar (HELO), DNS i kundërt, reputacioni i IP-së, protokolli, enkriptimi TLS dhe teksti origjinal i kokës `Received`.

Klikimi i dyfishtë mbi një rresht hap hartën. Te kokat rruga lexohet nga poshtë lart: EmailSnex e vë tashmë në rregull.

## 9. Harta

![Harta](07-map.png)

1. **Legjenda**: serverët e rrugës, marrësi, IP-të e lidhjeve dhe IP të tjera nga kokat, me ngjyrat e shkallës së rrezikshmërisë.
2. **Rruga e email-it** është vija portokalli. Butoni sipër me domenin e dërguesit e fsheh dhe e rishfaq.
3. **⧉** e shkëput hartën në një dritare më vete (e dobishme me dy ekrane). **Ngjite përsëri** e kthen në vend.
4. **◐** ngjyros shtetet e përshkuara.
5. **Një server**: numri është kalimi, ngjyra rrezikshmëria. Klik mbi pikë = detaje.
6. **Detajet** e pikës së zgjedhur.

Butonat e tjerë: **+** dhe **−** zmadhojnë dhe zvogëlojnë, **⌖** tregon gjithë rrugën, **⌂** kthehet te pamja fillestare, **◯** tregon gjithë botën. Tërhiqni me miun dhe zmadhoni me rrotën.

Për qytetet dhe organizatat duhet baza DB-IP (shihni [Cilësimet](#18-cilësimet)); edhe harta e detajuar me brigje, lumenj dhe emra qytetesh shkarkohet te Cilësimet.

## 10. Graf

![Graf](08-graph.png)

1. **Legjenda**: email-i në qendër, rruga e serverëve me portokalli, elementet e dyshimta me të kuqe. Klikim i dyfishtë mbi një nyjë = hap ose mbyll lidhjet e saj.
2. **Butonat**: ⧉ e shkëput grafin në një dritare, **+** dhe **−** zmadhim, ⌂ përshtat pamjen, ⟳ rillogarit vendosjen.
3. **Vendosja**: **Organik**, **Rrethor**, **Hierarkik** (parazgjedhje) dhe **Rrjetë**. **Zvogëlo kryqëzimet** rirendit nyjat që të kryqëzohen më pak vija.
4. **Detajet** e nyjës së zgjedhur.

Grafi lidh email-in me serverët, domenet (dërguesi, Përgjigju te, Return-Path), lidhjet dhe bashkëngjitjet: shihet menjëherë çfarë kanë të përbashkët dhe ku të çon secila.

## 11. Autentikimi

![Autentikimi](09-auth.png)

1. **SPF**: a ishte serveri që dorëzoi email-in i autorizuar nga domeni i zarfit (Return-Path)?
2. **DKIM**: nënshkrimet kriptografike të domenit, me algoritmin, kokat e nënshkruara dhe verifikimin e nënshkrimit.
3. **DMARC**: çfarë kërkon domeni i dërguesit të dukshëm (Nga) kur SPF dhe DKIM dështojnë, dhe nëse domenet janë të përputhura.
4. **ARC**: zinxhiri i autentikimit të serverëve përcjellës (lista postare, përcjellje automatike).

Më poshtë janë **vendimet e shkruara nga serverët gjatë rrugës** (Authentication-Results). Offline SPF, DKIM dhe DMARC nuk verifikohen vërtet: ndizni **Pyetje DNS (online)** dhe shtypni F5.

## 12. Kokat

![Kokat](10-headers.png)

1. **Emri** i kokës. Ato të rëndësishmet për analizën janë me ngjyrë.
2. **Vlera**, tashmë e dekoduar (edhe subjektet me shkronja të veçanta dhe emoji).
3. **Filtro kokat** tregon vetëm kokat që përmbajnë tekstin e shkruar.
4. **Burimi i plotë** hap mesazhin origjinal siç është.
5. **Detajet** e kokës së zgjedhur, e plotë.

## 13. Lidhjet

![Lidhjet](11-links.png)

1. **URL** e destinacionit. Lidhjet pas ridrejtimeve dhe gjurmuesve "shpalosen" për të treguar ku të çojnë vërtet.
2. **Teksti i dukshëm**: ajo që lexon marrësi. Nëse tregon një adresë të ndryshme nga URL e vërtetë, është shenjë e fortë phishing-u.
3. **Shënimet**: lidhje pa enkriptim, IP në vend të emrit, domene që imitojnë marka, URL të shkurtuara…
4. **Kopjo**, **VirusTotal ↗** dhe **urlscan ↗** kopjojnë lidhjen ose hapin faqen e saj te shërbimi. Vetë lidhja nuk hapet kurrë.
5. **Detajet** e lidhjes së zgjedhur.

## 14. Bashkëngjitjet

![Bashkëngjitjet](12-attachments.png)

1. **Emri** siç e deklaron email-i.
2. **Lloji i vërtetë**, i lexuar nga përmbajtja e skedarit: një `.pdf.exe` njihet si program Windows.
3. **SHA-256**: gjurma e skedarit, për ta kërkuar te shërbimet antivirus.
4. **MalwareBazaar ↗** dhe **VirusTotal ↗** kërkojnë gjurmën te shërbimi (skedari nuk dërgohet).
5. **Ruaj…** ruan bashkëngjitjen e zgjedhur. Bashkëngjitjet e rrezikshme marrin një prapashtesë të çaktivizuar (`_`), që të mos nisin me klikim të dyfishtë.
6. **Detajet**: madhësia, lloji i deklaruar dhe i vërtetë, hash-et MD5, SHA-1 dhe SHA-256.

## 15. Në thellësi

![Në thellësi](13-deep.png)

1. **Bashkëngjitjet në thellësi**: makro Office, JavaScript dhe veprime në PDF, kode QR në imazhe dhe PDF, arkiva të mbivendosura dhe të mbrojtura me fjalëkalim.
2. **Nënshkrimet DKIM dhe zinxhiri ARC**: kush nënshkroi çfarë, me cilin çelës dhe nëse nënshkrimi ka skaduar.
3. **Kronologjia**: të gjitha datat e email-it me radhë, me zonë kohore dhe vonesa. Data në të ardhmen ose që shkojnë prapa tregojnë koka të falsifikuara.
4. **Mosha e domeneve dhe certifikatat**: kur u regjistruan domenet dhe sa ditë para dërgimit (duhen shërbimet e jashtme). Një domen disa ditësh është sinjal i fortë.

Më poshtë: **domene dhe dërgues që imitojnë** marka të njohura ose domenet për t'u mbrojtur (shkronja të ndërruara, karaktere nga alfabete të tjera), lidhje të fshehura në HTML, formularë që dërgojnë të dhëna, rrjetet dhe hostimi i përdorur, struktura e mesazhit (koka të falsifikuara, MIME i keqformuar) dhe programi i dërgimit.

## 16. Shërbimet e jashtme

**Pyet shërbimet** (ose **Pyet tani** në skedë) kërkon informacion për domenet, IP-të, URL-të dhe hash-et e email-it. Te shërbimet dërgohen **vetëm këta tregues, kurrë përmbajtja e email-it**.

![Shërbimet e jashtme](14-intel.png)

1. **Treguesi**: domen, IP, URL ose hash.
2. **Shërbimi**: RDAP (mosha e domenit), DNSBL (lista të zeza), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Përfundimi**: keqdashës, i dyshimtë, i pastër ose i panjohur.
4. **Rezultati**: përmbledhja e përgjigjes. Klikim i dyfishtë = hap faqen e shërbimit.
5. **Pyet tani** përsërit pyetjen.

Pa çelësa punojnë vetëm shërbimet falas pa regjistrim (RDAP, DNSBL, urlscan, OTX). Çelësat API falas futen te [Cilësimet](#18-cilësimet). Rezultatet shtojnë tregues dhe mund ta rrisin rrezikshmërinë.

## 17. DNS

![DNS](15-dns.png)

1. **DNS i domeneve**: regjistrimet SPF, DMARC dhe MX dhe IP-të e domeneve të email-it dhe të lidhjeve, si dhe lista e pyetjeve të bëra.
2. Pyetjet nisen vetëm me **Pyetje DNS (online)** të ndezur. Serveri DNS dhe afati kohor zgjidhen te Cilësimet.

## 18. Cilësimet

![Cilësimet](16-config.png)

1. **Bazat e qyteteve dhe ASN të IP-ve · DB-IP Lite**: pa to harta mbetet bosh. **Shkarko / përditëso** e shkarkon (rreth 70 MB, falas), **Zgjidh skedarin .mmdb…** përdor një skedar që e keni tashmë.
2. **Hartë vektoriale · niveli i qyteteve**: **Shkarko hartën** instalon brigjet, kufijtë, lumenjtë dhe emrat e qyteteve.
3. **Hartë e errët** ndryshon ngjyrat e hartës.
4. **Lista reputacioni**: nyje Tor, gjurmues, malware, intervale cloud dhe Public Suffix List. **Shkarko / përditëso listat** i përditëson.
5. **DNS dhe rrjeti**: serveri DNS, afati kohor, pozicioni nga ip-api.com nëse mungon baza, shërbimet pa çelës dhe **domenet për t'u mbrojtur** (domenet tuaja: EmailSnex sinjalizon kush i imiton). **Ruaj** konfirmon.

Çdo shkarkim nis vetëm kur shtypni butonin dhe ndalet me **Ndërprit**. **Hap dosjen e të dhënave** dhe **Dosja e eksportit** hapin dosjet.

![Cilësimet, pjesa e dytë](17-config-2.png)

1. **Shërbime të jashtme · çelësa API**: **Regjistrohu ↗** hap faqen për të krijuar llogarinë falas, **Çelësi API ↗** faqen ku kopjoni çelësin.
2. **Ruaj çelësat** i ruan në `config.json`. Mos e ndani këtë skedar.
3. **Gjuha · Language**: gjuha e ndërfaqes.
4. **Kushtet e përdorimit** i shfaq përsëri.
5. **Kontrollo përditësimet** kontrollon, vetëm kur e shtypni, nëse ka version të ri. Nuk shkarkon asgjë.

## 19. Raportet dhe eksportet

Të gjithë skedarët shkojnë në dosjen e eksportit, me emrin e email-it dhe datën.

- **Krijo raportin** krijon raportin e email-it të hapur në dy skedarë me të njëjtin emër, HTML dhe PDF, dhe hap dosjen e raporteve. PDF-ja printohet me Edge ose Chrome; pa shfletues krijohet vetëm HTML-ja.
- **Eksporto JSON**: të gjitha të dhënat e analizës, për t'u përdorur me programe të tjera.
- **Eksporto IOC (STIX · MISP)**: treguesit (domene, IP, URL, hash, adresa) në formatet standarde STIX 2.1 dhe MISP, për t'i importuar në një platformë threat intelligence.
- **Ruaj bashkëngjitjet…**: ruan të gjitha bashkëngjitjet në një dosje; të rrezikshmet marrin një prapashtesë të çaktivizuar (`_`).
- **Hap dosjen e eksportit** hap dosjen.

Hash-et e skedarit të emailit (MD5, SHA-1, SHA-256) shkruhen edhe në raportin HTML dhe PDF (rreshti **Hash-i i skedarit**), në JSON (seksioni `file`) dhe në IOC-të STIX dhe MISP, si objekt *file* me emrin e emailit: kështu raporti mbetet i lidhur me skedarin origjinal.

## 20. Krahasimi i disa email-eve

**Krahaso email-e…** ju kërkon të zgjidhni të paktën dy email-e (ose një skedar `.mbox`). EmailSnex i analizon të gjitha dhe kërkon çfarë kanë të përbashkët.

![Krahasimi](19-compare.png)

1. **Email-et** e krahasuara, të numëruara, me nivel, subjekt dhe dërgues.
2. **Grupet**: email-et që ndoshta i përkasin së njëjtës fushatë.
3. **Elemente të përbashkëta**: dërgues, serverë, IP, lidhje, bashkëngjitje, tekst pothuajse i njëjtë, formularë, rendi i kokave, koka të falsifikuara… me numrat e email-eve që i ndajnë.
4. **Raport HTML** hap raportin e krahasimit, të ruajtur në dosjen e eksportit.
5. **Eksporto MISP** dhe **Eksporto STIX** eksportojnë treguesit e të gjitha email-eve.

## 21. Manuali

**Manuali** sipër (ose F1) hap këtë dritare.

![Manuali](21-manual.png)

1. **Kërko në manual** (Ctrl+F): Enter shkon te rezultati tjetër, Shift+Enter te i mëparshmi; ▼ dhe ▲ bëjnë të njëjtën gjë.
2. **Përmbajtja**: klikoni një kapitull për të shkuar atje.
3. Rezultatet e kërkimit janë të theksuara; i tanishmi me të verdhë.

Një klikim mbi një figurë e hap në madhësi të plotë. Esc pastron kërkimin dhe, i shtypur përsëri, mbyll dritaren.

## 22. Informacione dhe licenca

Hapet nga lidhja **Informacione dhe licenca** poshtë djathtas.

![Informacione dhe licenca](20-about.png)

Tregon versionin, autorin dhe licencën (GNU GPL v3), të dhënat dhe komponentët e palëve të treta me licencat e tyre, **Kushtet e përdorimit** dhe tekstin e plotë të licencave.

Licenca është GPL v3 me një **kusht shtesë atribuimi** (seksioni 7 i GPLv3): kush rishpërndan EmailSnex, të ndryshuar ose jo, duhet të ruajë emrin e autorit dhe shënimet e të drejtës së autorit, dhe versionet e ndryshuara duhet të shënohen si të tilla. Butoni **NOTICE** tregon tekstin e plotë të këtyre kushteve, **Të gjitha licencat** hap listën e bibliotekave, të dhënave dhe shërbimeve të palëve të treta.

## 23. Këshilla dhe probleme të shpeshta

- **Përdorni skedarin origjinal.** Një email i përcjellë humb kokat e dërguesit.
- **Kokat e shkruara nga dërguesi mund të jenë të shpikura.** Të besueshme janë vetëm kokat `Received` që shtojnë serverët marrës, në krye të mesazhit.
- **Harta është bosh.** Mungon baza e qyteteve: shkarkojeni te Cilësimet.
- **SPF, DKIM dhe DMARC tregojnë "—".** Jeni offline: ndizni **Pyetje DNS (online)** dhe shtypni F5.
- **Disa serverë nuk kanë IP.** Mesazhi te Detajet shpjegon pse: serveri nuk e shkroi adresën e vet, përdori një emër të brendshëm të rrjetit të ofruesit ose emri nuk ekziston në DNS publik.
- **PDF-ja nuk krijohet.** Duhet Edge ose Chrome i instaluar: raporti HTML mbetet dhe mund të printohet në PDF nga shfletuesi.
- **Një pikëzim i ulët nuk garanton asgjë.** Kini gjithmonë kujdes me lidhjet, bashkëngjitjet dhe kërkesat e pazakonta, sidomos për para ose fjalëkalime.
