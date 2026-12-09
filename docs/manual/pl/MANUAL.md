# EmailSnex — Instrukcja obsługi

## Do czego służy

EmailSnex służy do **oceny ryzyka wiadomości e-mail**. Gdy dostajesz wiadomość, która budzi wątpliwości (bank prosi o potwierdzenie hasła, firma kurierska żąda drobnej opłaty, w załączniku jest niespodziewana faktura), EmailSnex pomaga ustalić, zanim klikniesz lub odpowiesz, czy to phishing, oszustwo, czy prawdziwa wiadomość.

Podajesz plik wiadomości i otrzymujesz:

- **poziom ryzyka od 0 do 5**, od „brak sygnałów” do „niebezpieczna” (zob. [Skala zagrożenia](#5-skala-zagrożenia));
- **powody** oceny, czyli znalezione wskaźniki, każdy z wyjaśnieniem;
- **dowody**: skąd przyszła wiadomość, kto naprawdę ją wysłał, dokąd prowadzą linki, co zawierają załączniki;
- **raport** HTML i PDF do zachowania lub przekazania osobie odpowiedzialnej za bezpieczeństwo.

Jest przeznaczony zarówno dla osób bez wiedzy technicznej, które chcą jasnej odpowiedzi, jak i dla tych, którzy zawodowo analizują wiadomości e-mail.

EmailSnex analizuje podejrzaną wiadomość e-mail i mówi, jak bardzo jest niebezpieczna i dlaczego. Odtwarza trasę między serwerami, sprawdza uwierzytelnianie (SPF, DKIM, DMARC, ARC), bada linki i załączniki oraz pokazuje wszystko na mapie i na grafie. Działa w trybie **tylko do odczytu**: plik nie jest zmieniany, linki nie są otwierane, a załączniki nigdy nie są uruchamiane.

Pomarańczowe numery na obrazkach odpowiadają numerowanym listom w tekście.

## Spis treści

1. [Zanim zaczniesz](#1-zanim-zaczniesz)
2. [Pierwsze uruchomienie: język i warunki użytkowania](#2-pierwsze-uruchomienie-język-i-warunki-użytkowania)
3. [Okno główne](#3-okno-główne)
4. [Otwieranie wiadomości](#4-otwieranie-wiadomości)
5. [Skala zagrożenia](#5-skala-zagrożenia)
6. [Podsumowanie](#6-podsumowanie)
7. [Wskaźniki](#7-wskaźniki)
8. [Trasa](#8-trasa)
9. [Mapa](#9-mapa)
10. [Graf](#10-graf)
11. [Uwierzytelnianie](#11-uwierzytelnianie)
12. [Nagłówki](#12-nagłówki)
13. [Linki](#13-linki)
14. [Załączniki](#14-załączniki)
15. [Szczegóły (analiza pogłębiona)](#15-szczegóły-analiza-pogłębiona)
16. [Usługi zewnętrzne](#16-usługi-zewnętrzne)
17. [DNS](#17-dns)
18. [Ustawienia](#18-ustawienia)
19. [Raporty i eksport](#19-raporty-i-eksport)
20. [Porównywanie wielu wiadomości](#20-porównywanie-wielu-wiadomości)
21. [Podręcznik](#21-podręcznik)
22. [Informacje i licencje](#22-informacje-i-licencje)
23. [Porady i częste problemy](#23-porady-i-częste-problemy)

---

## 1. Zanim zaczniesz

EmailSnex działa w systemach Windows 10 i 11 i niczego nie instaluje w systemie.

Formaty, które możesz otworzyć:

- `.eml` (standardowy format, który zapisze prawie każdy program pocztowy);
- `.msg` (Outlook);
- `.emlx` (Apple Mail);
- `.mbox` (archiwum z wieloma wiadomościami: wybierasz, którą analizować);
- `.zip` z wiadomością w środku;
- `.txt` z samymi nagłówkami.

Do pełnej analizy użyj **oryginalnego pliku**: przekazana dalej wiadomość traci nagłówki nadawcy i pokazuje tylko twój serwer.

Przy wyłączonych przełącznikach analiza jest **całkowicie offline**: żadne zapytanie nie opuszcza komputera. Funkcje online (DNS i usługi zewnętrzne) uruchamiają się tylko wtedy, gdy je włączysz.

## 2. Pierwsze uruchomienie: język i warunki użytkowania

Przy pierwszym uruchomieniu pojawia się okno, którego nie można zamknąć ani schować za innymi.

![Wybór języka](01-language.png)

1. **Wybierz język**: Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά lub Shqip. Można go później zmienić w Ustawieniach.

![Warunki użytkowania](02-terms.png)

1. **Przeczytaj warunki użytkowania** w wybranym języku.
2. **Akceptuję** staje się aktywne dopiero po przewinięciu tekstu do końca.
3. **Odrzucam** zamyka program.

Akceptacja jest zapisywana: okno pojawi się ponownie tylko wtedy, gdy zmieni się wersja warunków. Warunki można przeczytać ponownie w Ustawieniach i w rozdziale [Informacje i licencje](#22-informacje-i-licencje).

## 3. Okno główne

![Okno główne](03-main.png)

1. **Otwórz e-mail…** (Ctrl+O) wybiera plik do analizy. Zobacz [Otwieranie wiadomości](#4-otwieranie-wiadomości).
2. **Wklej nagłówki…** analizuje nagłówki skopiowane z programu pocztowego, bez pliku.
3. **Analizuj ponownie** (F5) powtarza analizę tego samego pliku, na przykład po włączeniu zapytań DNS.
4. **Porównaj wiadomości…** szuka tego, co łączy kilka wiadomości. Zobacz [Porównywanie wielu wiadomości](#20-porównywanie-wielu-wiadomości).
5. **Odpytaj usługi** wysyła domeny, adresy IP, URL-e i skróty do usług zewnętrznych (nigdy treści wiadomości). Pod spodem widać, które usługi są aktywne. Zobacz [Usługi zewnętrzne](#16-usługi-zewnętrzne).
6. **Dane**: **Utwórz raport**, **Eksportuj JSON**, **Eksportuj IOC (STIX · MISP)**, **Zapisz załączniki…** i **Otwórz folder eksportu**. Zobacz [Raporty i eksport](#19-raporty-i-eksport).
7. **Opcje**: **Zapytania DNS (online)** naprawdę sprawdza SPF, DKIM i DMARC oraz szuka nazw serwerów; **Automatyczne usługi zewnętrzne** odpytuje usługi przy każdej otwartej wiadomości.
8. **Stan**: wynik SPF, DKIM, DMARC, ARC i poziom zagrożenia, zawsze widoczne.
9. Nazwa otwartej wiadomości. Przycisk 📂 otwiera inny plik.
10. **Podręcznik** (F1) otwiera tę instrukcję.
11. **OFFLINE** lub **ONLINE · DNS** oraz werdykt z punktami.
12. Karty u góry podsumowują wiadomość: **Zagrożenie**, **SPF · DKIM · DMARC**, **Przeskoki** (serwery po drodze), **Czas doręczenia**, **Wskaźniki** i **Linki · załączniki**.
13. Zakładki analizy: Ustawienia, Podsumowanie, Wskaźniki, Trasa, Mapa, Graf, Uwierzytelnianie, Nagłówki, Linki, Załączniki, Szczegóły, Usługi i DNS. Liczba obok nazwy mówi, ile elementów zawiera.
14. **Szczegóły** (panel po prawej): wszystko, co wiadomo o wierszu zaznaczonym w tabeli, punkcie na mapie lub węźle grafu.
15. **Log**: co program zrobił krok po kroku, błędy na czerwono.
16. Pasek na dole pokazuje ostatni komunikat. Po prawej są skróty klawiszowe i link **Informacje i licencje**.

Każda nowa wiadomość lub porównanie czyści wszystkie widoki z poprzednimi danymi.

## 4. Otwieranie wiadomości

- **Otwórz e-mail…** (Ctrl+O): wybierz plik `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` lub `.txt`. Przy pliku `.mbox` pojawia się lista wiadomości; przycisk **Inna wiadomość z mbox** pozwala potem wybrać inną.
- Plik można też otworzyć, przeciągając go na ikonę EmailSnex.
- **Wklej nagłówki…** otwiera okno, w które wklejasz nagłówki (lub całą wiadomość):

![Wklej nagłówki](18-paste.png)

1. Gdzie znaleźć nagłówki: w Gmailu ⋮ → **Pokaż oryginał**; w Outlooku **Plik → Właściwości → Nagłówki internetowe**; w Outlooku w przeglądarce ⋯ → **Widok → Wyświetl szczegóły wiadomości**.
2. Wklej tutaj tekst.
3. **Analizuj** uruchamia analizę.
4. **Anuluj** zamyka okno.

Bez treści wiadomości brakuje linków i załączników: trasa, uwierzytelnianie i nagłówki są analizowane mimo to.

## 5. Skala zagrożenia

Każdy znaleziony wskaźnik jest wart pewną liczbę punktów. Suma daje poziom od 0 do 5:

| Poziom | Punkty | Znaczenie |
|---|---|---|
| 0 | 0 | brak sygnałów |
| 1 | 1–2 | kilka nietypowych szczegółów |
| 2 | 3–4 | warto przyjrzeć się uważnie |
| 3 | 5–7 | podejrzana |
| 4 | 8–11 | bardzo podejrzana |
| 5 | 12 lub więcej | niebezpieczna |

Poprawne SPF, DKIM i DMARC mówią tylko, że wiadomość naprawdę wysłała domena nadawcy, a nie że ta domena jest wiarygodna. Wiele wiadomości phishingowych korzysta z domen kupionych kilka dni wcześniej i poprawnie uwierzytelnionych: dlatego liczą się też wiek domen, nazwy podszywające się pod znane marki, linki i załączniki.

Niski wynik nie gwarantuje, że wiadomość jest bezpieczna.

## 6. Podsumowanie

![Podsumowanie](04-summary.png)

1. **Werdykt**: poziom, punkty i liczba wskaźników. Pod nim najpoważniejsze wskaźniki.
2. **Skala** użyta do poziomu, z wyróżnionym poziomem tej wiadomości.
3. **Nadawca i odbiorcy**: temat, nadawca (Od), odbiorcy, Odpowiedz do, Return-Path, data, Message-ID i program użyty do wysyłki.
4. Wartości na pomarańczowo są **podejrzane**: tutaj odpowiedzi trafiłyby na adres Gmail inny niż nadawcy.
5. **Uwierzytelnianie**: podsumowanie SPF, DKIM, DMARC i ARC. Niżej są **trasa** między serwerami i **treść** (tekst, HTML, linki, załączniki).

Na dole podsumowania, w części **File**, są nazwa, format, rozmiar i ścieżka pliku oraz jego **skróty MD5, SHA-1 i SHA-256**. Są liczone z pliku dokładnie takiego, jaki jest na dysku, przed jakimkolwiek przetwarzaniem, i służą jako **łańcuch dowodowy** (chain of custody): każdy, kto ponownie obliczy skrót tego samego pliku (na przykład w Windows poleceniem `certutil -hashfile plik.eml SHA256`), musi otrzymać tę samą wartość. Dzięki temu można wykazać, że analizowany plik jest dokładnie tym otrzymanym i nie został zmieniony. Dla plików .msg, .mbox i .zip jest też **SHA-256 wiadomości** faktycznie wyodrębnionej z pliku i przeanalizowanej.

## 7. Wskaźniki

![Wskaźniki](05-indicators.png)

1. **Punkty**: jak mocno wskaźnik wpływa na poziom zagrożenia.
2. **Kategoria**: Tożsamość, Trasa, Uwierzytelnianie, Treść, Załączniki lub Usługi zewnętrzne.
3. **Wskaźnik**: co znaleziono, prostymi słowami.
4. **Szczegół**: dowód (nagłówek, link, skrót…).
5. **Szczegóły**: zaznacz wiersz, aby przeczytać pełne wyjaśnienie.

Wskaźniki są posortowane od najpoważniejszego. Kolor wiersza odpowiada skali zagrożenia.

## 8. Trasa

![Trasa](06-route.png)

1. **#**: kolejność przeskoków, od nadawcy do odbiorcy.
2. **IP** serwera, który przekazał wiadomość do następnego przeskoku.
3. **Pozycja** i **Org / ASN**: miasto, kraj i organizacja zarządzająca adresem IP.
4. **Opóźnienie** względem poprzedniego przeskoku. Ujemne opóźnienie oznacza zły zegar lub sfałszowany nagłówek.
5. **Szczegóły** zaznaczonego przeskoku: deklarowana nazwa (HELO), odwrotny DNS, reputacja IP, protokół, szyfrowanie TLS i oryginalny tekst nagłówka `Received`.

Dwukrotne kliknięcie wiersza otwiera mapę. W nagłówkach trasę czyta się od dołu do góry: EmailSnex od razu układa ją w kolejności.

## 9. Mapa

![Mapa](07-map.png)

1. **Legenda**: serwery trasy, odbiorca, adresy IP linków i inne adresy IP z nagłówków, w kolorach skali zagrożenia.
2. **Trasa wiadomości** to pomarańczowa linia. Przycisk u góry z domeną nadawcy ukrywa ją i pokazuje ponownie.
3. **⧉** odłącza mapę do osobnego okna (przydatne przy dwóch ekranach). **Przypnij z powrotem** przywraca ją na miejsce.
4. **◐** koloruje kraje, przez które przeszła wiadomość.
5. **Serwer**: numer to przeskok, kolor to poziom zagrożenia. Kliknięcie punktu = szczegóły.
6. **Szczegóły** zaznaczonego punktu.

Pozostałe przyciski: **+** i **−** przybliżają i oddalają, **⌖** pokazuje całą trasę, **⌂** wraca do widoku początkowego, **◯** pokazuje cały świat. Przeciąga się myszą, przybliża kółkiem.

Do pokazania miast i organizacji potrzebna jest baza DB-IP (zobacz [Ustawienia](#18-ustawienia)); szczegółową mapę z wybrzeżami, rzekami i nazwami miast także pobiera się w Ustawieniach.

## 10. Graf

![Graf](08-graph.png)

1. **Legenda**: wiadomość w środku, trasa serwerów na pomarańczowo, podejrzane elementy na czerwono. Dwukrotne kliknięcie węzła = rozwinięcie lub zwinięcie jego połączeń.
2. **Przyciski**: ⧉ odłącza graf do okna, **+** i **−** powiększenie, ⌂ dopasowuje widok, ⟳ ponownie rozmieszcza węzły.
3. **Układ**: **Organiczny**, **Kołowy**, **Hierarchiczny** (domyślny) i **Siatka**. **Zmniejsz przecięcia** przestawia węzły tak, by mniej linii się krzyżowało.
4. **Szczegóły** zaznaczonego węzła.

Graf łączy wiadomość z serwerami, domenami (nadawca, Odpowiedz do, Return-Path), linkami i załącznikami: od razu widać, co mają wspólnego i dokąd wszystko prowadzi.

## 11. Uwierzytelnianie

![Uwierzytelnianie](09-auth.png)

1. **SPF**: czy serwer, który doręczył wiadomość, był upoważniony przez domenę koperty (Return-Path)?
2. **DKIM**: podpisy kryptograficzne domeny, z algorytmem, podpisanymi nagłówkami i weryfikacją podpisu.
3. **DMARC**: czego żąda domena widocznego nadawcy (Od), gdy SPF i DKIM zawodzą, i czy domeny są zgodne.
4. **ARC**: łańcuch uwierzytelniania serwerów przekazujących (listy mailingowe, automatyczne przekierowania).

Niżej są **werdykty zapisane przez serwery po drodze** (Authentication-Results). W trybie offline SPF, DKIM i DMARC nie są naprawdę sprawdzane: włącz **Zapytania DNS (online)** i naciśnij F5.

## 12. Nagłówki

![Nagłówki](10-headers.png)

1. **Nazwa** nagłówka. Ważne dla analizy są wyróżnione kolorem.
2. **Wartość**, już zdekodowana (także tematy z polskimi znakami i emoji).
3. **Filtruj nagłówki** pokazuje tylko nagłówki zawierające wpisany tekst.
4. **Pełne źródło** otwiera oryginalną wiadomość bez zmian.
5. **Szczegóły** zaznaczonego nagłówka, w całości.

## 13. Linki

![Linki](11-links.png)

1. **URL** docelowy. Linki ukryte za przekierowaniami i trackerami są „rozwijane”, by pokazać, dokąd naprawdę prowadzą.
2. **Widoczny tekst**: to, co czyta odbiorca. Jeśli pokazuje inny adres niż prawdziwy URL, to silny znak phishingu.
3. **Uwagi**: linki nieszyfrowane, IP zamiast nazwy, domeny podszywające się pod marki, skrócone URL-e…
4. **Kopiuj**, **VirusTotal ↗** i **urlscan ↗** kopiują link lub otwierają jego stronę w usłudze. Sam link nigdy nie jest otwierany.
5. **Szczegóły** zaznaczonego linku.

## 14. Załączniki

![Załączniki](12-attachments.png)

1. **Nazwa** podana w wiadomości.
2. **Prawdziwy typ**, odczytany z zawartości pliku: plik `.pdf.exe` zostaje rozpoznany jako program Windows.
3. **SHA-256**: odcisk pliku, do sprawdzenia w usługach antywirusowych.
4. **MalwareBazaar ↗** i **VirusTotal ↗** szukają odcisku w usłudze (plik nie jest wysyłany).
5. **Zapisz…** zapisuje zaznaczony załącznik. Niebezpieczne załączniki dostają rozbrojone rozszerzenie (`_`), więc nie uruchomią się po dwukrotnym kliknięciu.
6. **Szczegóły**: rozmiar, typ deklarowany i prawdziwy, skróty MD5, SHA-1 i SHA-256.

## 15. Szczegóły (analiza pogłębiona)

![Szczegóły](13-deep.png)

1. **Załączniki szczegółowo**: makra Office, JavaScript i akcje w plikach PDF, kody QR w obrazach i PDF-ach, archiwa zagnieżdżone i chronione hasłem.
2. **Podpisy DKIM i łańcuch ARC**: kto co podpisał, jakim kluczem i czy podpis wygasł.
3. **Chronologia**: wszystkie daty wiadomości po kolei, ze strefą czasową i opóźnieniami. Daty w przyszłości lub cofające się wskazują na sfałszowane nagłówki.
4. **Wiek domen i certyfikaty**: kiedy zarejestrowano domeny i ile dni przed wysyłką (potrzebne są usługi zewnętrzne). Domena sprzed kilku dni to silny sygnał.

Niżej: **domeny i nadawcy podszywający się** pod znane marki lub pod domeny do ochrony (zamienione litery, znaki z innych alfabetów), linki ukryte w HTML, formularze wysyłające dane, używane sieci i hosting, budowa wiadomości (sfałszowane nagłówki, błędny MIME) i program do wysyłki.

## 16. Usługi zewnętrzne

**Odpytaj usługi** (lub **Odpytaj teraz** w zakładce) pobiera informacje o domenach, adresach IP, URL-ach i skrótach z wiadomości. Do usług trafiają **tylko te wskaźniki, nigdy treść wiadomości**.

![Usługi zewnętrzne](14-intel.png)

1. **Wskaźnik**: domena, IP, URL lub skrót.
2. **Usługa**: RDAP (wiek domeny), DNSBL (czarne listy), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Wynik**: złośliwy, podejrzany, czysty lub nieznany.
4. **Rezultat**: podsumowanie odpowiedzi. Dwukrotne kliknięcie = otwiera stronę usługi.
5. **Odpytaj teraz** powtarza zapytanie.

Bez kluczy działają tylko darmowe usługi bez rejestracji (RDAP, DNSBL, urlscan, OTX). Darmowe klucze API wpisuje się w [Ustawienia](#18-ustawienia). Wyniki dodają wskaźniki i mogą podnieść poziom zagrożenia.

## 17. DNS

![DNS](15-dns.png)

1. **DNS domen**: rekordy SPF, DMARC i MX oraz adresy IP domen z wiadomości i linków, a także lista wykonanych zapytań.
2. Zapytania są wysyłane tylko przy włączonych **Zapytaniach DNS (online)**. Serwer DNS i limit czasu wybiera się w Ustawieniach.

## 18. Ustawienia

![Ustawienia](16-config.png)

1. **Bazy miast i ASN adresów IP · DB-IP Lite**: bez nich mapa jest pusta. **Pobierz / aktualizuj** pobiera bazę (około 70 MB, za darmo), **Wybierz plik .mmdb…** używa pliku, który już masz.
2. **Mapa wektorowa · poziom miast**: **Pobierz mapę** instaluje wybrzeża, granice, rzeki i nazwy miast.
3. **Ciemna mapa** zmienia kolory mapy.
4. **Listy reputacji**: węzły Tor, trackery, malware, zakresy chmur i Public Suffix List. **Pobierz / aktualizuj listy** je aktualizuje.
5. **DNS i sieć**: serwer DNS, limit czasu, lokalizacja z ip-api.com przy braku bazy, usługi bez klucza i **domeny do ochrony** (twoje domeny: EmailSnex wskaże, kto się pod nie podszywa). **Zapisz** potwierdza.

Każde pobieranie zaczyna się dopiero po naciśnięciu przycisku i zatrzymuje przyciskiem **Przerwij**. **Otwórz folder danych** i **Folder eksportu** otwierają foldery.

![Ustawienia, druga część](17-config-2.png)

1. **Usługi zewnętrzne · klucze API**: **Zarejestruj się ↗** otwiera stronę zakładania darmowego konta, **Klucz API ↗** stronę, z której kopiuje się klucz.
2. **Zapisz klucze** zapisuje je w `config.json`. Nie udostępniaj tego pliku.
3. **Język · Language**: język interfejsu.
4. **Warunki użytkowania** pokazuje je ponownie.
5. **Sprawdź aktualizacje** sprawdza, tylko po naciśnięciu, czy jest nowa wersja. Niczego nie pobiera.

## 19. Raporty i eksport

Wszystkie pliki trafiają do folderu eksportu, z nazwą wiadomości i datą.

- **Utwórz raport** tworzy raport otwartej wiadomości w dwóch plikach o tej samej nazwie, HTML i PDF, i otwiera folder raportów. PDF jest drukowany przez Edge lub Chrome; bez przeglądarki powstaje tylko HTML.
- **Eksportuj JSON**: wszystkie dane analizy, do użycia w innych programach.
- **Eksportuj IOC (STIX · MISP)**: wskaźniki (domeny, IP, URL-e, skróty, adresy) w standardowych formatach STIX 2.1 i MISP, do importu na platformę threat intelligence.
- **Zapisz załączniki…**: zapisuje wszystkie załączniki w folderze; niebezpieczne dostają rozbrojone rozszerzenie (`_`).
- **Otwórz folder eksportu** otwiera folder.

Skróty pliku wiadomości (MD5, SHA-1, SHA-256) są zapisywane także w raporcie HTML i PDF (wiersz **Skrót pliku**), w JSON (sekcja `file`) oraz w IOC STIX i MISP jako obiekt *file* z nazwą wiadomości: dzięki temu raport pozostaje powiązany z oryginalnym plikiem.

## 20. Porównywanie wielu wiadomości

**Porównaj wiadomości…** prosi o wybranie co najmniej dwóch wiadomości (lub pliku `.mbox`). EmailSnex analizuje wszystkie i szuka tego, co je łączy.

![Porównanie](19-compare.png)

1. **Porównywane wiadomości**, ponumerowane, z poziomem, tematem i nadawcą.
2. **Grupy**: wiadomości, które prawdopodobnie należą do tej samej kampanii.
3. **Wspólne elementy**: nadawcy, serwery, IP, linki, załączniki, prawie identyczny tekst, formularze, kolejność nagłówków, sfałszowane nagłówki… z numerami wiadomości, które je dzielą.
4. **Raport HTML** otwiera raport porównania, zapisany w folderze eksportu.
5. **Eksportuj MISP** i **Eksportuj STIX** eksportują wskaźniki ze wszystkich wiadomości.

## 21. Podręcznik

**Podręcznik** u góry (lub F1) otwiera to okno.

![Podręcznik](21-manual.png)

1. **Szukaj w instrukcji** (Ctrl+F): Enter przechodzi do następnego wyniku, Shift+Enter do poprzedniego; ▼ i ▲ robią to samo.
2. **Spis treści**: kliknij rozdział, aby do niego przejść.
3. Wyniki wyszukiwania są podświetlone; bieżący na żółto.

Kliknięcie obrazka otwiera go w pełnym rozmiarze. Esc czyści wyszukiwanie, a naciśnięty ponownie zamyka okno.

## 22. Informacje i licencje

Otwiera się linkiem **Informacje i licencje** w prawym dolnym rogu.

![Informacje i licencje](20-about.png)

Pokazuje wersję, autora i licencję (GNU GPL v3), dane i komponenty firm trzecich z ich licencjami, **Warunki użytkowania** i pełny tekst licencji.

Licencja to GPL v3 z **dodatkowym warunkiem uznania autorstwa** (sekcja 7 GPLv3): kto rozpowszechnia EmailSnex, zmieniony lub nie, musi zachować nazwisko autora i informacje o prawach autorskich, a zmienione wersje muszą być oznaczone jako takie. Przycisk **NOTICE** pokazuje pełny tekst tych warunków, **Wszystkie licencje** otwiera listę bibliotek, danych i usług zewnętrznych.

## 23. Porady i częste problemy

- **Używaj oryginalnego pliku.** Przekazana dalej wiadomość traci nagłówki nadawcy.
- **Nagłówki pisane przez nadawcę mogą być zmyślone.** Wiarygodne są tylko nagłówki `Received` dodane przez serwery odbiorcze, na górze wiadomości.
- **Mapa jest pusta.** Brakuje bazy miast: pobierz ją w Ustawieniach.
- **SPF, DKIM i DMARC pokazują „—”.** Pracujesz offline: włącz **Zapytania DNS (online)** i naciśnij F5.
- **Niektóre serwery nie mają IP.** Komunikat w Szczegółach wyjaśnia dlaczego: serwer nie zapisał swojego adresu, użył wewnętrznej nazwy z sieci dostawcy albo nazwa nie istnieje w publicznym DNS.
- **PDF nie powstaje.** Potrzebny jest zainstalowany Edge lub Chrome: raport HTML i tak zostaje i można go wydrukować do PDF z przeglądarki.
- **Niski wynik niczego nie gwarantuje.** Zawsze uważaj na linki, załączniki i nietypowe prośby, zwłaszcza o pieniądze lub hasła.
