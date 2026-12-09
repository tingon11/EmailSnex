# EmailSnex — Manuel d'utilisation

## À quoi ça sert

EmailSnex sert à **évaluer le risque d'un e-mail**. Quand vous recevez un message qui ne vous inspire pas confiance (une banque qui demande de confirmer votre mot de passe, un transporteur qui réclame un petit paiement, une facture inattendue en pièce jointe), EmailSnex vous aide à savoir, avant de cliquer ou de répondre, s'il s'agit d'hameçonnage, d'une arnaque ou d'un message légitime.

Vous lui donnez le fichier de l'e-mail et vous obtenez :

- un **niveau de risque de 0 à 5**, de « aucun signal » à « dangereux » (voir [L'échelle de dangerosité](#5-léchelle-de-dangerosité)) ;
- les **raisons** du verdict, c'est-à-dire les indicateurs trouvés, chacun expliqué ;
- les **preuves** : d'où vient l'e-mail, qui l'a vraiment envoyé, où mènent les liens, ce que contiennent les pièces jointes ;
- un **rapport** HTML et PDF à conserver ou à transmettre au responsable de la sécurité.

Il est conçu aussi bien pour les non-spécialistes qui veulent une réponse claire que pour ceux qui analysent des e-mails par métier.

EmailSnex analyse un e-mail suspect et vous dit à quel point il est dangereux et pourquoi. Il reconstitue le trajet entre les serveurs, vérifie l'authentification (SPF, DKIM, DMARC, ARC), examine les liens et les pièces jointes et place tout sur une carte et sur un graphe. Il travaille en **lecture seule** : le fichier n'est pas modifié, les liens ne sont pas ouverts et les pièces jointes ne sont jamais exécutées.

Les numéros orange sur les images correspondent aux listes numérotées du texte.

## Sommaire

1. [Avant de commencer](#1-avant-de-commencer)
2. [Premier lancement : langue et conditions d'utilisation](#2-premier-lancement--langue-et-conditions-dutilisation)
3. [La fenêtre principale](#3-la-fenêtre-principale)
4. [Ouvrir un e-mail](#4-ouvrir-un-e-mail)
5. [L'échelle de dangerosité](#5-léchelle-de-dangerosité)
6. [Résumé](#6-résumé)
7. [Indicateurs](#7-indicateurs)
8. [Trajet](#8-trajet)
9. [Carte](#9-carte)
10. [Graphe](#10-graphe)
11. [Authentification](#11-authentification)
12. [En-têtes](#12-en-têtes)
13. [Liens](#13-liens)
14. [Pièces jointes](#14-pièces-jointes)
15. [Approfondi](#15-approfondi)
16. [Services externes](#16-services-externes)
17. [DNS](#17-dns)
18. [Réglages](#18-réglages)
19. [Rapports et exports](#19-rapports-et-exports)
20. [Comparer plusieurs e-mails](#20-comparer-plusieurs-e-mails)
21. [Le manuel](#21-le-manuel)
22. [Informations et licences](#22-informations-et-licences)
23. [Conseils et problèmes fréquents](#23-conseils-et-problèmes-fréquents)

---

## 1. Avant de commencer

EmailSnex fonctionne sous Windows 10 et 11 et n'installe rien dans le système.

Formats que vous pouvez ouvrir :

- `.eml` (le format standard, que presque tous les logiciels de messagerie savent enregistrer) ;
- `.msg` (Outlook) ;
- `.emlx` (Apple Mail) ;
- `.mbox` (archive de plusieurs messages : vous choisissez lequel analyser) ;
- `.zip` contenant un e-mail ;
- `.txt` avec les seuls en-têtes.

Pour une analyse complète, utilisez le **fichier d'origine** : un e-mail transféré perd les en-têtes de l'expéditeur et ne montre que votre propre serveur.

Interrupteurs éteints, l'analyse est **entièrement hors ligne** : aucune requête ne quitte le PC. Les fonctions en ligne (DNS et services externes) ne démarrent que si vous les activez.

## 2. Premier lancement : langue et conditions d'utilisation

Au premier lancement, une fenêtre apparaît ; elle ne peut être ni fermée ni passée derrière les autres.

![Choix de la langue](01-language.png)

1. **Choisissez la langue** : Italiano, English, Deutsch, Français, Español, Nederlands, Polski, Ελληνικά ou Shqip. Elle se change plus tard dans les Réglages.

![Conditions d'utilisation](02-terms.png)

1. **Lisez les conditions d'utilisation** dans la langue choisie.
2. **J'accepte** ne s'active qu'après avoir fait défiler le texte jusqu'au bout.
3. **Je refuse** ferme le programme.

L'acceptation est enregistrée : la fenêtre ne réapparaît que si les conditions changent de version. Vous pouvez les relire depuis les Réglages et depuis [Informations et licences](#22-informations-et-licences).

## 3. La fenêtre principale

![Fenêtre principale](03-main.png)

1. **Ouvrir un e-mail…** (Ctrl+O) choisit le fichier à analyser. Voir [Ouvrir un e-mail](#4-ouvrir-un-e-mail).
2. **Coller les en-têtes…** analyse des en-têtes copiés depuis votre messagerie, sans fichier.
3. **Réanalyser** (F5) refait l'analyse du même fichier, par exemple après avoir activé les requêtes DNS.
4. **Comparer des e-mails…** cherche ce que plusieurs e-mails ont en commun. Voir [Comparer plusieurs e-mails](#20-comparer-plusieurs-e-mails).
5. **Interroger les services** envoie domaines, IP, URL et empreintes aux services externes (jamais le contenu de l'e-mail). En dessous, vous voyez quels services sont actifs. Voir [Services externes](#16-services-externes).
6. **Données** : **Créer le rapport**, **Exporter JSON**, **Exporter les IOC (STIX · MISP)**, **Enregistrer les pièces jointes…** et **Ouvrir le dossier d'export**. Voir [Rapports et exports](#19-rapports-et-exports).
7. **Options** : **Requêtes DNS (en ligne)** vérifie réellement SPF, DKIM et DMARC et cherche les noms des serveurs ; **Services externes automatiques** interroge les services à chaque e-mail ouvert.
8. **État** : le résultat de SPF, DKIM, DMARC, ARC et la dangerosité, toujours visibles.
9. Le nom de l'e-mail ouvert. Le bouton 📂 ouvre un autre fichier.
10. **Manuel** (F1) ouvre ce manuel.
11. **OFFLINE** ou **ONLINE · DNS**, et le verdict avec ses points.
12. Les cartes du haut résument l'e-mail : **Dangerosité**, **SPF · DKIM · DMARC**, **Relais** (serveurs traversés), **Délai de remise**, **Indicateurs** et **Liens · pièces jointes**.
13. Les onglets de l'analyse : Réglages, Résumé, Indicateurs, Trajet, Carte, Graphe, Authentification, En-têtes, Liens, Pièces jointes, Approfondi, Services et DNS. Le nombre à côté du nom indique combien d'éléments il contient.
14. **Détails** : tout ce que l'on sait de la ligne choisie dans un tableau, du point de la carte ou du nœud du graphe.
15. **Log** : ce que le programme a fait, étape par étape, avec les erreurs en rouge.
16. La barre du bas affiche le dernier message. À droite se trouvent les raccourcis clavier et le lien **Informations et licences**.

Chaque nouvel e-mail ou comparaison vide tous les écrans des données précédentes.

## 4. Ouvrir un e-mail

- **Ouvrir un e-mail…** (Ctrl+O) : choisissez un fichier `.eml`, `.msg`, `.emlx`, `.mbox`, `.zip` ou `.txt`. Avec un `.mbox`, la liste des messages s'affiche ; le bouton **Autre message de la mbox** permet ensuite d'en choisir un autre.
- Vous pouvez aussi ouvrir un fichier en le faisant glisser sur l'icône d'EmailSnex.
- **Coller les en-têtes…** ouvre une fenêtre où coller les en-têtes (ou le message entier) :

![Coller les en-têtes](18-paste.png)

1. Où trouver les en-têtes : dans Gmail ⋮ → **Afficher l'original** ; dans Outlook **Fichier → Propriétés → En-têtes Internet** ; dans Outlook sur le web ⋯ → **Afficher → Afficher les détails du message**.
2. Collez le texte ici.
3. **Analyser** lance l'analyse.
4. **Annuler** ferme la fenêtre.

Sans le corps du message, les liens et les pièces jointes manquent : le trajet, l'authentification et les en-têtes sont tout de même analysés.

## 5. L'échelle de dangerosité

Chaque indicateur trouvé vaut des points. Le total donne le niveau de 0 à 5 :

| Niveau | Points | Signification |
|---|---|---|
| 0 | 0 | aucun signal |
| 1 | 1–2 | quelques détails inhabituels |
| 2 | 3–4 | à regarder attentivement |
| 3 | 5–7 | suspect |
| 4 | 8–11 | très suspect |
| 5 | 12 ou plus | dangereux |

Des SPF, DKIM et DMARC valides disent seulement que l'e-mail a vraiment été envoyé par le domaine expéditeur, pas que ce domaine soit fiable. Beaucoup d'hameçonnages utilisent des domaines achetés quelques jours plus tôt et correctement authentifiés : c'est pourquoi l'âge des domaines, les noms qui imitent des marques connues, les liens et les pièces jointes comptent aussi.

Un score bas ne garantit pas que l'e-mail est sûr.

## 6. Résumé

![Résumé](04-summary.png)

1. **Le verdict** : niveau, points et nombre d'indicateurs. En dessous, les indicateurs les plus graves.
2. **L'échelle** utilisée pour le niveau, avec celui de cet e-mail mis en évidence.
3. **Expéditeur et destinataires** : objet, expéditeur (De), destinataires, Répondre à, Return-Path, date, Message-ID et programme utilisé pour l'envoi.
4. Les valeurs en orange sont **suspectes** : ici, les réponses iraient à une adresse Gmail différente de l'expéditeur.
5. **Authentification** : le résumé de SPF, DKIM, DMARC et ARC. Plus bas viennent le **trajet** entre les serveurs et le **contenu** (texte, HTML, liens, pièces jointes).

En bas du résumé, dans la partie **File**, se trouvent le nom, le format, la taille et le chemin du fichier ainsi que ses **empreintes MD5, SHA-1 et SHA-256**. Elles sont calculées sur le fichier tel qu'il est sur le disque, avant tout traitement, et servent de **chaîne de traçabilité des preuves** (chain of custody) : quiconque recalcule l'empreinte du même fichier (par exemple avec `certutil -hashfile fichier.eml SHA256` sous Windows) doit obtenir la même valeur, ce qui permet de prouver que le fichier analysé est bien celui reçu et qu'il n'a pas été modifié. Pour les fichiers .msg, .mbox et .zip il y a aussi le **SHA-256 du message** réellement analysé, extrait du fichier.

## 7. Indicateurs

![Indicateurs](05-indicators.png)

1. **Points** : le poids de l'indicateur sur la dangerosité.
2. **Catégorie** : Identité, Trajet, Authentification, Contenu, Pièces jointes ou Services externes.
3. **Indicateur** : ce qui a été trouvé, dit simplement.
4. **Détail** : la preuve (l'en-tête, le lien, l'empreinte…).
5. **Détails** : sélectionnez une ligne pour lire l'explication complète.

Les indicateurs sont triés du plus grave au moins grave. La couleur de la ligne suit l'échelle de dangerosité.

## 8. Trajet

![Trajet](06-route.png)

1. **#** : l'ordre des relais, de l'expéditeur au destinataire.
2. **IP** du serveur qui a remis l'e-mail au relais suivant.
3. **Position** et **Org / ASN** : ville, pays et organisation qui gère l'IP.
4. **Retard** par rapport au relais précédent. Un retard négatif signifie une horloge fausse ou un en-tête falsifié.
5. **Détails** du relais choisi : nom déclaré (HELO), DNS inverse, réputation de l'IP, protocole, chiffrement TLS et texte d'origine de l'en-tête `Received`.

Un double clic sur une ligne ouvre la carte. Dans les en-têtes, le trajet se lit de bas en haut : EmailSnex le remet déjà dans l'ordre.

## 9. Carte

![Carte](07-map.png)

1. **La légende** : serveurs du trajet, destinataire, IP des liens et autres IP trouvées dans les en-têtes, aux couleurs de l'échelle de dangerosité.
2. **Le trajet de l'e-mail** est la ligne orange. Le bouton en haut avec le domaine de l'expéditeur la masque et la réaffiche.
3. **⧉** détache la carte dans une fenêtre séparée (pratique avec deux écrans). **Rattacher** la remet à sa place.
4. **◐** colore les pays traversés.
5. **Un serveur** : le numéro est le relais, la couleur la dangerosité. Clic sur le point = détails.
6. **Détails** du point choisi.

Les autres boutons : **+** et **−** zooment, **⌖** cadre le trajet, **⌂** revient à la vue initiale, **◯** montre le monde entier. On déplace avec la souris et on zoome avec la molette.

Pour voir villes et organisations, il faut la base DB-IP (voir [Réglages](#18-réglages)) ; la carte détaillée avec côtes, fleuves et noms de villes se télécharge aussi dans les Réglages.

## 10. Graphe

![Graphe](08-graph.png)

1. **La légende** : l'e-mail au centre, le trajet des serveurs en orange, les éléments suspects en rouge. Double clic sur un nœud = ouvrir ou fermer ses liens.
2. **Les boutons** : ⧉ détache le graphe dans une fenêtre, **+** et **−** zooment, ⌂ ajuste la vue, ⟳ recalcule la disposition.
3. **Disposition** : **Organique**, **Circulaire**, **Hiérarchique** (par défaut) et **Grille**. **Réduire les croisements** réordonne les nœuds pour croiser moins de lignes.
4. **Détails** du nœud choisi.

Le graphe relie l'e-mail aux serveurs, aux domaines (expéditeur, Répondre à, Return-Path), aux liens et aux pièces jointes : on voit tout de suite ce qu'ils ont en commun et où tout pointe.

## 11. Authentification

![Authentification](09-auth.png)

1. **SPF** : le serveur qui a remis l'e-mail était-il autorisé par le domaine de l'enveloppe (Return-Path) ?
2. **DKIM** : les signatures cryptographiques du domaine, avec l'algorithme, les en-têtes signés et la vérification de la signature.
3. **DMARC** : ce que demande le domaine de l'expéditeur visible (De) quand SPF et DKIM échouent, et si les domaines sont alignés.
4. **ARC** : la chaîne d'authentification des serveurs de transfert (listes de diffusion, transferts automatiques).

Plus bas figurent les **verdicts écrits par les serveurs de passage** (Authentication-Results). Hors ligne, SPF, DKIM et DMARC ne sont pas réellement vérifiés : activez **Requêtes DNS (en ligne)** et appuyez sur F5.

## 12. En-têtes

![En-têtes](10-headers.png)

1. **Nom** de l'en-tête. Ceux qui comptent pour l'analyse sont en couleur.
2. **Valeur**, déjà décodée (y compris les objets avec accents et emoji).
3. **Filtrer les en-têtes** n'affiche que les en-têtes contenant le texte saisi.
4. **Source complète** ouvre le message d'origine tel quel.
5. **Détails** de l'en-tête choisi, en entier.

## 13. Liens

![Liens](11-links.png)

1. **URL** de destination. Les liens derrière des redirections et des traqueurs sont « déroulés » pour montrer où ils mènent vraiment.
2. **Texte visible** : ce que lit la personne qui reçoit l'e-mail. S'il montre une adresse différente de la vraie URL, c'est un signe fort d'hameçonnage.
3. **Notes** : liens non chiffrés, IP à la place du nom, domaines qui imitent des marques, URL raccourcies…
4. **Copier**, **VirusTotal ↗** et **urlscan ↗** copient le lien ou ouvrent sa page sur le service. Le lien lui-même n'est jamais ouvert.
5. **Détails** du lien choisi.

## 14. Pièces jointes

![Pièces jointes](12-attachments.png)

1. **Nom** déclaré par l'e-mail.
2. **Type réel**, lu dans le contenu du fichier : un `.pdf.exe` est reconnu comme programme Windows.
3. **SHA-256** : l'empreinte du fichier, à rechercher dans les services antivirus.
4. **MalwareBazaar ↗** et **VirusTotal ↗** cherchent l'empreinte sur le service (le fichier n'est pas envoyé).
5. **Enregistrer…** enregistre la pièce jointe choisie. Les pièces dangereuses reçoivent une extension désamorcée (`_`), pour qu'elles ne démarrent pas sur un double clic.
6. **Détails** : taille, type déclaré et réel, empreintes MD5, SHA-1 et SHA-256.

## 15. Approfondi

![Approfondi](13-deep.png)

1. **Pièces jointes en profondeur** : macros Office, JavaScript et actions dans les PDF, QR codes dans les images et les PDF, archives imbriquées et protégées par mot de passe.
2. **Signatures DKIM et chaîne ARC** : qui a signé quoi, avec quelle clé, et si la signature a expiré.
3. **Chronologie** : toutes les dates de l'e-mail dans l'ordre, avec fuseau horaire et retards. Des dates dans le futur ou qui reculent indiquent des en-têtes falsifiés.
4. **Âge des domaines et certificats** : quand les domaines ont été enregistrés et combien de jours avant l'envoi (il faut les services externes). Un domaine de quelques jours est un signal fort.

Plus bas : **domaines et expéditeurs qui imitent** des marques connues ou les domaines à protéger (lettres inversées, caractères d'autres alphabets), liens cachés dans le HTML, formulaires qui envoient des données, réseaux et hébergeurs utilisés, structure du message (en-têtes falsifiés, MIME malformé) et programme d'envoi.

## 16. Services externes

**Interroger les services** (ou **Interroger maintenant** dans l'onglet) demande des informations sur les domaines, IP, URL et empreintes de l'e-mail. **Seuls ces indicateurs sont envoyés aux services, jamais le contenu de l'e-mail**.

![Services externes](14-intel.png)

1. **Indicateur** : domaine, IP, URL ou empreinte.
2. **Service** : RDAP (âge du domaine), DNSBL (listes noires), VirusTotal, AbuseIPDB, abuse.ch, urlscan.io, OTX, Safe Browsing, Shodan, ipinfo.io…
3. **Issue** : malveillant, suspect, sain ou inconnu.
4. **Résultat** : le résumé de la réponse. Double clic = ouvre la page du service.
5. **Interroger maintenant** relance l'interrogation.

Sans clés, seuls fonctionnent les services gratuits sans inscription (RDAP, DNSBL, urlscan, OTX). Les clés API gratuites se saisissent dans [Réglages](#18-réglages). Les résultats ajoutent des indicateurs et peuvent augmenter la dangerosité.

## 17. DNS

![DNS](15-dns.png)

1. **DNS des domaines** : les enregistrements SPF, DMARC et MX et les IP des domaines de l'e-mail et des liens, ainsi que la liste des requêtes effectuées.
2. Les requêtes ne partent que si **Requêtes DNS (en ligne)** est activé. Le serveur DNS et le délai se choisissent dans les Réglages.

## 18. Réglages

![Réglages](16-config.png)

1. **Bases des villes et ASN des IP · DB-IP Lite** : sans elles, la carte reste vide. **Télécharger / mettre à jour** la télécharge (environ 70 Mo, gratuite), **Choisir un fichier .mmdb…** utilise un fichier que vous avez déjà.
2. **Carte vectorielle · niveau ville** : **Télécharger la carte** installe côtes, frontières, fleuves et noms de villes.
3. **Carte sombre** change les couleurs de la carte.
4. **Listes de réputation** : nœuds Tor, traqueurs, malware, plages cloud et Public Suffix List. **Télécharger / mettre à jour les listes** les met à jour.
5. **DNS et réseau** : serveur DNS, délai, position via ip-api.com si la base manque, services sans clé et **domaines à protéger** (vos domaines : EmailSnex signale qui les imite). **Enregistrer** confirme.

Chaque téléchargement ne démarre que lorsque vous appuyez sur le bouton et s'arrête avec **Interrompre**. **Ouvrir le dossier des données** et **Dossier d'export** ouvrent les dossiers.

![Réglages, deuxième partie](17-config-2.png)

1. **Services externes · clés API** : **S'inscrire ↗** ouvre la page pour créer le compte gratuit, **Clé API ↗** celle où copier la clé.
2. **Enregistrer les clés** les enregistre dans `config.json`. Ne partagez pas ce fichier.
3. **Langue · Language** : la langue de l'interface.
4. **Conditions d'utilisation** les affiche à nouveau.
5. **Rechercher des mises à jour** vérifie, seulement quand vous appuyez, s'il existe une nouvelle version. Rien n'est téléchargé.

## 19. Rapports et exports

Tous les fichiers vont dans le dossier d'export, avec le nom de l'e-mail et la date.

- **Créer le rapport** crée le rapport de l'e-mail ouvert en deux fichiers du même nom, HTML et PDF, et ouvre le dossier des rapports. Le PDF est imprimé avec Edge ou Chrome ; sans navigateur, seul le HTML est créé.
- **Exporter JSON** : toutes les données de l'analyse, pour d'autres programmes.
- **Exporter les IOC (STIX · MISP)** : les indicateurs (domaines, IP, URL, empreintes, adresses) aux formats standard STIX 2.1 et MISP, à importer dans une plateforme de threat intelligence.
- **Enregistrer les pièces jointes…** : enregistre toutes les pièces jointes dans un dossier ; les dangereuses reçoivent une extension désamorcée (`_`).
- **Ouvrir le dossier d'export** ouvre le dossier.

Les empreintes du fichier de l'e-mail (MD5, SHA-1, SHA-256) figurent aussi dans le rapport HTML et PDF (ligne **Empreinte du fichier**), dans le JSON (section `file`) et dans les IOC STIX et MISP, comme objet *file* portant le nom de l'e-mail : le rapport reste ainsi lié au fichier d'origine.

## 20. Comparer plusieurs e-mails

**Comparer des e-mails…** demande de choisir au moins deux e-mails (ou un fichier `.mbox`). EmailSnex les analyse tous et cherche ce qu'ils ont en commun.

![Comparaison](19-compare.png)

1. **Les e-mails** comparés, numérotés, avec niveau, objet et expéditeur.
2. **Groupes** : les e-mails qui appartiennent probablement à la même campagne.
3. **Éléments communs** : expéditeurs, serveurs, IP, liens, pièces jointes, texte presque identique, formulaires, ordre des en-têtes, en-têtes falsifiés… avec les numéros des e-mails qui les partagent.
4. **Rapport HTML** ouvre le rapport de la comparaison, enregistré dans le dossier d'export.
5. **Exporter MISP** et **Exporter STIX** exportent les indicateurs de tous les e-mails.

## 21. Le manuel

**Manuel** en haut (ou F1) ouvre cette fenêtre.

![Manuel](21-manual.png)

1. **Rechercher dans le manuel** (Ctrl+F) : Entrée va au résultat suivant, Maj+Entrée au précédent ; ▼ et ▲ font de même.
2. **Sommaire** : cliquez sur un chapitre pour y aller.
3. Les résultats sont surlignés ; le résultat courant est en jaune.

Un clic sur une image l'ouvre en taille réelle. Échap vide la recherche et, pressé à nouveau, ferme la fenêtre.

## 22. Informations et licences

S'ouvre depuis le lien **Informations et licences** en bas à droite.

![Informations et licences](20-about.png)

Affiche la version, l'auteur et la licence (GNU GPL v3), les données et composants tiers avec leurs licences, les **Conditions d'utilisation** et le texte complet des licences.

La licence est la GPL v3 avec une **condition supplémentaire d'attribution** (section 7 de la GPLv3) : quiconque redistribue EmailSnex, modifié ou non, doit conserver le nom de l'auteur et les mentions de copyright, et les versions modifiées doivent être signalées comme telles. Le bouton **NOTICE** affiche le texte complet de ces conditions, **Toutes les licences** ouvre la liste des bibliothèques, données et services tiers.

## 23. Conseils et problèmes fréquents

- **Utilisez le fichier d'origine.** Un e-mail transféré perd les en-têtes de l'expéditeur.
- **Les en-têtes écrits par l'expéditeur peuvent être inventés.** Seuls les `Received` ajoutés par les serveurs d'arrivée, en haut du message, sont fiables.
- **La carte est vide.** La base des villes manque : téléchargez-la dans les Réglages.
- **SPF, DKIM et DMARC affichent « — ».** Vous êtes hors ligne : activez **Requêtes DNS (en ligne)** et appuyez sur F5.
- **Certains serveurs n'ont pas d'IP.** Le message dans Détails explique pourquoi : le serveur n'a pas écrit son adresse, a utilisé un nom interne au réseau du fournisseur, ou le nom n'existe pas dans le DNS public.
- **Le PDF n'est pas créé.** Edge ou Chrome doit être installé : le rapport HTML reste disponible et peut être imprimé en PDF depuis le navigateur.
- **Un score bas ne garantit rien.** Méfiez-vous toujours des liens, des pièces jointes et des demandes inhabituelles, surtout d'argent ou de mots de passe.
