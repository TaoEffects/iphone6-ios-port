# Critère final (YouTube / YouTube Music) + versions de support Apple — vérifié le 7 décembre 2026

> Sous-tâche de la MISSION iPHONE 6. Toutes les données de ce rapport ont été vérifiées **en direct le 7 déc 2026** (API iTunes, pages App Store FR+US live, API ipsw.me v4, page Apple Security Releases live, extraction partielle des BuildManifest IPSW via requêtes HTTP Range sur le CDN Apple, Wayback Machine, presse). Aucun IPSW complet téléchargé (extractions ≤ ~300 Ko). Aucune commande touchant le téléphone.

---

## 0. La réponse tout de suite

**Non, iOS 16.7 ne suffit plus, et iOS 15.8 non plus.** Au 7 décembre 2026 :

- **YouTube** (v21.49.5, sortie hier) : minimum **iOS 17.0** (vérifié API iTunes + pages App Store fr et us).
- **YouTube Music** (v9.49, sortie hier) : minimum **iOS 17.0** (mêmes vérifications).
- YouTube est passé de 16.0 → 17.0 **en août 2026** (v21.3x) ; YTM en **octobre 2026**.
- L'App Store **fonctionne toujours** sur iOS 12.5.8 / 15.8 / 16.7 fin 2026, et Apple a **réémis iOS 12.5.8 le 26 janvier 2026** (refresh de certificats) — mais les versions *courantes* des apps Google ne s'y installent plus. Le mécanisme « dernière version compatible » (officiel Apple) permet d'installer d'anciennes versions si l'app est dans l'historique d'achats du compte.
- **Le dernier kernel Apple jamais compilé pour l'A8 (T7000) est celui de tvOS 26.6.1 (build 23L781, 26 oct 2026) pour l'Apple TV HD (j42d) — Darwin 25.6.x, ligne XNU-12377.** L'Apple TV HD a été coupée de tvOS 27 (sept 2026) : 26.6.1 est définitivement le dernier.
- **Conséquence stratégie** : pour que le critère « YouTube + YTM installables » passe par les apps actuelles, un port iOS-like doit **déclarer ≥ iOS 17**. Les bases 13.7/14.8/15.8/16.7 (refract, n61-patcher) ne passent plus l'installation fraîche depuis l'été/automne 2026. La cible réaliste : **userspace iPadOS 18.7.12 (22H390, dernier userspace Apple arm64 non-PAC, A10) + kernel tvOS 26.6.1 j42d (Darwin 25.6, le plus récent pour T7000)** — et un « iOS 26-like » est impossible côté userspace (plus aucune slice arm64 non-PAC dans la ligne 26).
- Bonus crucial : **le critère final est déjà satisfait aujourd'hui par Apple lui-même sur du matériel A8 stock** — l'Apple TV HD (même SoC T7000 que l'iPhone 6, CPID 28672) fait tourner l'app YouTube tvOS sur tvOS 26.6.1. Le port n'a pas à inventer l'impossible : il doit reproduire ce qu'Apple fait déjà tourner sur le même silicium.

---

## 1. YouTube / YouTube Music : minimum iOS aujourd'hui (déc. 2026)

### 1.1 YouTube — App Store id 544007664

**API iTunes lookup (7 déc 2026, FR et US identiques)** — `curl 'https://itunes.apple.com/lookup?id=544007664&country=fr'` :

```json
"trackId": 544007664,
"trackName": "YouTube",
"bundleId": "com.google.ios.youtube",
"version": "21.49.5",
"minimumOsVersion": "17.0",
"currentVersionReleaseDate": "2026-12-06T19:22:54Z",
"fileSizeBytes": "407624704"
```

- ⚠️ Correction de bundle : c'est **`com.google.ios.youtube`**, pas « com.google.iphone.youtube » comme indiqué dans le brief.
- Le champ `requiredDeviceCapabilities` est **absent/null** dans la réponse lookup (l'API ne le renvoie plus pour cette app).
- Même résultat pour `country=us` (v21.49.5, min 17.0).

**Page App Store live (7 déc 2026)** — https://apps.apple.com/fr/app/youtube/id544007664, section Compatibilité :

> **iPhone**
> Nécessite iOS 17.0 ou version ultérieure.
> **iPad**
> Nécessite iPadOS 17.0 ou version ultérieure.
> **Apple TV**
> Nécessite tvOS 13.0 ou version ultérieure.

Page US (https://apps.apple.com/us/app/youtube/id544007664) :

> **iPhone** — Requires iOS 17.0 or later.
> **iPad** — Requires iPadOS 17.0 or later.
> **Apple TV** — Requires tvOS 13.0 or later.

À retenir : l'app YouTube tvOS accepte encore **tvOS 13.0+** → elle s'installe sur l'Apple TV HD en tvOS 26.6.1 (cf. §5).

### 1.2 YouTube Music — App Store id 1017492454

**API iTunes lookup (7 déc 2026, FR et US)** — `curl 'https://itunes.apple.com/lookup?id=1017492454&country=us'` :

```json
"trackId": 1017492454,
"trackName": "YouTube Music",
"bundleId": "com.google.ios.youtubemusic",
"version": "9.49",
"minimumOsVersion": "17.0",
"currentVersionReleaseDate": "2026-12-06T18:10:00Z"
```

- ⚠️ Correction de bundle : **`com.google.ios.youtubemusic`**, pas « com.google.iphone.ytmusic ».
- Page FR : « **iPhone** — Nécessite iOS 17.0 ou version ultérieure. », « **iPad** — Nécessite iPadOS 17.0 ou version ultérieure. », et (Apple Watch) « Nécessite iOS 17.0 et watchOS 10.0 ou version ultérieure. »
- Page US : « Requires iOS 17.0 or later. » / « Requires iPadOS 17.0 or later. »
- **Pas de section Apple TV** sur la page YTM : il n'existe **pas d'app YouTube Music tvOS**.

### 1.3 Historique daté du minimum iOS (Wayback Machine, snapshots de la page App Store US)

| Snapshot Wayback | Minimum iOS YouTube | App courante visible |
|---|---|---|
| 2022-05-01 | **iOS 12.0** | — |
| 2023-02-02 | **iOS 14.0** | — |
| 2023-06-02 → 2023-12-18 | iOS 14.0 | — |
| 2024-06-04 → 2024-12-21 | **iOS 15.0** | — |
| 2025-05-02 | iOS 15.0 | — |
| 2025-06-03 | **iOS 16.0** | — |
| 2026-08-01 | iOS 16.0 | **v21.30.5** |
| **2026-09-01** | **iOS 17.0** ← bascule ici | **v21.35.3** |
| 2026-11-01 | iOS 17.0 | — |
| 2026-12-07 (live) | iOS 17.0 | v21.49.5 |

Source : snapshots `https://web.archive.org/web/<date>/https://apps.apple.com/us/app/youtube/id544007664` (grep « Requires iOS X »). La bascule 16→17 est donc arrivée **entre le 1er août et le 1er septembre 2026, avec une version 21.3x** (v21.30.5 = encore 16.0 ; v21.35.3 = 17.0). La dernière version installable sur un système « iOS 16-like » est donc **≈ v21.30.x** (début août 2026).

YTM (mêmes snapshots sur id1017492454) : iOS **15.0** (nov 2024) → **16.0** (juil 2025 → sept 2026) → **17.0** (snapshot du 1er nov 2026). Bascule YTM ≈ **octobre 2026**.

Corroboration presse :
- MacRumors, 3 juin 2025 — https://www.macrumors.com/2025/06/03/youtube-ios-app-dropped-support-iphones/ : « YouTube has updated its iOS app to version 20.22.1, which now requires iOS 16 or later to install and run. » (→ confirme la bascule 15→16 de juin 2025, v20.22.1.)
- onejailbreak — https://onejailbreak.com/blog/youtube-drops-ios-16/ : « YouTube's latest iOS app now requires iOS 17.0. YouTube's iOS app now lists iOS and iPadOS 17.0 as the minimum version. » (site de niche, Cloudflare-bloqué au curl, cité via la recherche — cohérent avec toutes les mesures directes.)
- teltarif.de — https://www.teltarif.de/en/youtube-iphone-systemanforderungen/news/105749.html : « the new version of the streaming application now requires at least iOS 17 ».
- Reddit r/ios — https://www.reddit.com/r/ios/comments/1w1bpq0/youtube_no_longer_supports_ios_16/ : « Google has officially dropped support for devices running IOS 16. Screenshot from my iPhone 8 on IOS 16.7.16. »

### 1.4 Docs Google (« exigences système ») : officielles mais à la traîne

Vérifiées en direct le 7 déc 2026 — **les docs Google contredisent l'App Store** :

- https://support.google.com/youtube/answer/3227660 (iPhone & iPad) : « **Note:** Downloading the app requires iOS 14 or later. » — obsolète (réel : 17.0).
- https://support.google.com/youtube/answer/78358 (System requirements & supported devices) : « Smartphones & tablets : Phones & tablets running Android 6.0 Marshmallow or later ; **iPhones & iPads running iOS 12 or later** » — très large (couvre le service/web), contredit l'App Store.
- https://support.google.com/youtube/answer/6098135 (modèles non supportés) : « If you can't update your app, it's most likely that your version of iOS no longer supports the newer version of the YouTube app. To get the latest version of the YouTube app, update to the latest iOS. » et le fallback officiel Google : « …visit m.youtube.com in your mobile browser. »

**Verdict §1 : iOS 16.7 ne suffit PLUS pour installer YouTube/YTM courants (depuis août 2026 pour YouTube, octobre 2026 pour YTM). iOS 15.8 ne suffisait déjà plus depuis juin 2025 (YouTube) / mi-2025 (YTM). iOS 12.5.8 depuis 2023.** Seule la version *déclarée* par l'OS compte pour l'App Store ; les solutions de contournement (dernière version compatible, web) sont au §2 et §6.

---

## 2. L'App Store marche-t-il encore sur iOS 12.5.8 / 15.8 / 16.7 fin 2026 ?

### 2.1 Oui — et Apple a réémis iOS 12.5.8 en janvier 2026

Fait majeur vérifié sur 3 sources indépendantes : **Apple a (re)poussé iOS 12.5.8 (16H88) le 26 janvier 2026** pour les appareils iOS 12 :

- API ipsw.me : iPhone7,2 → `12.5.8/16H88 released=2026-01-26T18:21:55Z`, URL CDN Apple `https://updates.cdn-apple.com/2026WinterFCS/fullrestores/047-28352/…/iPhone_4.7_12.5.8_16H88_Restore.ipsw` (chemin « 2026WinterFCS » = cycle hiver 2026), toujours **signé** le 7 déc 2026.
- Page Apple Security Releases (live, 7 déc 2026) — https://support.apple.com/en-us/HT201222 : « iOS 12.5.8 and iPadOS 12.5.8 — This update has no published CVE entries. — **iPhone 5s, iPhone 6, iPhone 6 Plus**, iPad Air, iPad mini 2, iPad mini 3, and iPod touch (6th generation) — 26 Jan 2026 ».
- Dashpadd (article mis à jour 3 déc 2026 — source secondaire, mais l'explication colle au « no published CVE entries » d'Apple) — https://dashpadd.com/ios-12-5-8-supported-apps/ : « In January 2026, Apple pushed iOS 12.5.8 to a set of devices they hadn't touched in years. iPhone 5s. iPhone 6. […] The update itself was tiny – **a certificate refresh so iMessage, FaceTime, and device activation keep working past 2027**. »

Autrement dit : Apple a payé pour que la ligne iOS 12 reste **activable et utilisable** (donc App Store inclus) au-delà de 2027.

### 2.2 L'App Store lui-même : témoignages 2026

- Reddit r/iPhone6, 2026 — https://www.reddit.com/r/iPhone6/comments/1uiuvca/bought_an_iphone_6_for_12_in_2026_how_can_i_still/ : « Apple Music and Spotify still work if you download Spotify on a new device on the same account. Discord still works too! » (App Store iPhone 6/iOS 12.5.8 opérationnel en 2026, via le mécanisme de dernière version compatible.)
- Reddit r/LegacyJailbreak, 2026 — https://www.reddit.com/r/LegacyJailbreak/comments/1wrhllg/trying_to_make_an_iphone_6_on_ios_1258_actually/ : l'auteur installe des apps via l'App Store (« App Store > Try to use AppStore++ to downgrade older version »).
- Pour iOS 15.8/16.7 : évidemment oui — Apple patche encore ces lignes (15.8.8 et 16.7.16 sortis le **11 mai 2026**, 18.7.12 le **9 nov 2026**, cf. §3) et les fils Reddit nov 2026 montrent des iPhone 7/8 en 15.7/16.7 utilisant l'App Store normalement.

### 2.3 Le mécanisme « dernière version compatible » (officiel Apple, toujours actif en 2026)

- AppleInsider — https://appleinsider.com/inside/ios/tips/how-to-get-apps-for-old-iphones-and-ipads : « If you have an older iPhone or iPad that can't run iOS 17 — or even iOS 10 for that matter — **you're still able to download and use compatible versions of apps**. »
- **La subtilité qui nous intéresse** : l'offre de dernière version compatible ne sort que si l'app figure dans l'historique d'achats du compte. Dashpadd (12.5.8) : « If they aren't, how to download apps on an old iPad walks through the two-minute "borrow a modern iPhone or Mac" step that gets a fresh app into your Purchased list without needing to own a second App… » — le contournement : « acheter » (gratuit) l'app depuis un appareil moderne, puis l'App Store du vieux device propose la dernière version compatible.
- Dashpadd iOS 16.7 (2026) — https://dashpadd.com/ios-16-7-supported-apps/ : « YouTube – **won't install fresh. The current app needs iOS 17. If it's already on your phone it keeps running for now, but no updates come**… »
- Reddit r/ios : « You also need to have YouTube downloaded prior to the last supported version or before it was labeled as "Requires iOS 17 or later" »
- Installation fraîche SANS historique d'achat : refusée. Témoignage Apple Community — https://discussions.apple.com/thread/254793429 : « Sorry, **YouTube requires iOS 14 or later**. · iOS 12.5.7 is the latest iOS security update for iPhone 6. »

**Traduction pour la mission** : avec le compte Apple de Tao, « acheter » YouTube/YTM depuis un appareil moderne suffit à débloquer l'installation de la dernière version compatible sur n'importe quel iOS (12.5.8 inclus). Sur iOS 12.5.8 ça donnerait un YouTube v18.x (2023) ; sur un 16.7-like, un YouTube v21.30.x (août 2026). Ces vieilles versions se lancent encore (r/iOS12, 2024 : « YouTube still works on all of my iOS 12 devices which is many. » — https://www.reddit.com/r/iOS12/comments/19bw1zn/), mais c'est une bombe à retardement : Google peut couper le serveur n'importe quand, et Dashpadd note que « current Netflix, YouTube or banking apps » ne marchent plus correctement sur 12.5.8.

### 2.4 Date de fin de service de l'App Store sur vieux iOS

**Apple ne publie aucune date.** J'ai cherché : pas de page « app compatibility » iOS équivalente à celle de macOS 32-bit ; le seul signal officiel est le refresh de certificats de jan 2026 (« keep working past 2027 », cf. §2.1) et le fait qu'Apple maintienne encore les lignes 12.5.8/15.8/16.7/18.7 en 2026 (§3). En première approximation : App Store iOS 12/15/16 vivant au moins jusqu'en 2027, iOS 17+ sans horizon visible. **Mais** le critère YouTube ne doit PAS reposer là-dessus : le vrai critère passe par la version *déclarée* par l'OS (§8).

---

## 3. Tableau des versions de support Apple — chaque ligne vérifiée

Méthode : API `https://api.ipsw.me/v4/device/<identifiant>?type=ipsw` (champs version/buildid/signed/releasedate), **croisée** avec la page Apple Security Releases (https://support.apple.com/en-us/HT201222) qui liste les appareils par mise à jour, + HEAD sur le CDN Apple pour les fichiers clés. Le statut « signé » vient d'ipsw.me (vérification TSS communautaire) ; pour la ligne critique (AppleTV5,3) j'ai corrobé par 4 voies indépendantes (cf. §4).

| Appareil (identifiant) | Board / SoC | Dernière version signée (7 déc 2026) | Sortie | Croisement Apple |
|---|---|---|---|---|
| **iPhone 6** (iPhone7,2) | N61AP, t7000 (A8) | **iOS 12.5.8 (16H88)** — signé | 26 jan 2026 (réémission) | Security Releases : « iOS 12.5.8 … iPhone 5s, **iPhone 6**, iPhone 6 Plus … 26 Jan 2026 » |
| **iPhone 6 Plus** (iPhone7,1) | N56AP, t7000 (A8) | **iOS 12.5.8 (16H88)** — signé | 26 jan 2026 | Security Releases : même entrée (« iPhone 6 Plus ») |
| **iPhone 6s** (iPhone8,1) | N71AP, s8000 (A9) | **iOS 15.8.8 (19H422)** — signé | 11 mai 2026 | Security Releases : « iOS 15.8.8 … iPhone 6s (all models) … 11 May 2026 » |
| **iPhone 8 Plus** (iPhone10,2) | D21AP, t8015 (A11) | **iOS 16.7.16 (20H392)** — signé | 11 mai 2026 | Security Releases : « iOS 16.7.16 … iPhone 8, **iPhone 8 Plus**, iPhone X … 11 May 2026 » |
| **iPad mini 4** (iPad5,1) | J96AP, **t7000 (A8)** | **iPadOS 15.8.8 (19H422)** — signé | 11 mai 2026 | Security Releases : « iOS 15.8.8 … iPad mini (4th generation) … 11 May 2026 » |
| **Apple TV HD** (AppleTV5,3) | J42dAP, **t7000 (A8)** | **tvOS 26.6.1 (23L781)** — signé | 26 oct 2026 | Security Releases : « tvOS 26.6.1 … **Apple TV HD** and Apple TV 4K 1st generation … 26 Oct 2026 » |
| **iPad 7e gén** (iPad7,11 WiFi / iPad7,12 cell) | J171AP/J172AP, t8010 (A10) | **iPadOS 18.7.12 (22H390)** — signé | 9 nov 2026 | Security Releases : « iOS 18.7.12 and iPadOS 18.7.12 … iPhone XS, iPhone XS Max, iPhone XR, **iPad 7th generation** … 09 Nov 2026 » |
| **iPhone XR** (iPhone11,8) | N841AP, t8020 (A12) | **iOS 18.7.12 (22H390)** — signé | 9 nov 2026 | Security Releases : même entrée (« iPhone XR ») |
| Bonus : **HomePod 1re gén** (AudioAccessory1,1) | B238aAP, **t7000 (A8)** | **audioOS 18.6 (22M84)** — OTA uniquement | 29 juil 2025 | ipsw.me (type=ota) ; pas d'IPSW restore ; abandonné ensuite |

Détails notables :

- **AppleTV5,3 a en plus deux vieux firmwares encore signés** : tvOS 13.4.8 (17M61) et 10.2.2 (14W756) — bizarrerie Apple TV connue (Apple laisse d'anciens builds signés sur Apple TV ; utile pour la scène checkm8).
- **L'Apple TV HD, l'iPhone 6 et l'iPad mini 4 partagent le même SoC** : ipsw.me donne pour AppleTV5,3 `boardconfig: J42dAP, platform: t7000, cpid: 28672`, pour iPhone7,2 `boardconfig: N61AP, platform: t7000, cpid: 28672` et pour iPad5,1 `boardconfig: J96AP, platform: t7000, cpid: 28672`. CPID identique = même silicium. (Noter que l'iPad mini 4, pourtant A8, est plafonné à iPadOS 15.8.8 : Apple n'a jamais compilé d'iPadOS 16+ pour l'A8 — seule la ligne tvOS a continué.)
- Contexte générations (page Security Releases, citations exactes) : « iOS 26 and iPadOS 26 — **iPhone 11 and later**, iPad Pro 12.9-inch 3rd generation and later… » (l'iPhone XR/XS est donc coupé à partir d'iOS 26, son dernier iOS = 18.7.12) ; « tvOS 27.2 — Apple TV 4K 2nd generation and later » (l'Apple TV HD est coupée à partir de tvOS 27).
- Preuve « arm64 non-PAC vivant en 2026 » : extraction partielle du BuildManifest de l'IPSW iPadOS 18.7.12 (iPad7,11) sur le CDN Apple — `ProductVersion: 18.7.12, ProductBuildVersion: 22H390, Board: j171ap, KernelCache: path=kernelcache.release.ipad7c`, + fichiers `DeviceTree.j171ap.im4p`, `DeviceTree.j172ap.im4p`, `sep-firmware.j171.RELEASE.im4p`, `sep-firmware.j172.RELEASE.im4p`. Apple livre donc toujours des builds complets pour l'A10 (arm64 sans PAC) dans la ligne 18.7.x.

---

## 4. AppleTV5,3 (J42d) : TOUS les builds tvOS + le kernel A8 le plus récent

### 4.1 Liste complète des builds tvOS pour AppleTV5,3 (source : API ipsw.me v4, `releasedate` des firmwares ; dates corroborées par Last-Modified du CDN Apple)

tvOS 16.x :
| Version | Build | Sortie |
|---|---|---|
| 16.0 | 20J373 | 2022-09-12 |
| 16.1 | 20K71 | 2022-10-24 |
| 16.2 | 20K362 | 2022-12-13 |
| 16.3 | 20K650 | 2023-01-24 |
| 16.3.1 | 20K661 | 2023-02-06 |
| 16.3.2 | 20K672 | 2023-02-13 |
| 16.4 | 20L497 | 2023-03-27 |
| 16.4.1 | 20L498 | 2023-04-12 |
| 16.5 | 20L563 | 2023-05-18 |
| 16.6 | 20M73 | 2023-07-24 |

tvOS 17.x (OUI, l'Apple TV HD a bien eu tvOS 17) :
| Version | Build | Sortie |
|---|---|---|
| 17.0 | 21J354 | 2023-09-18 |
| 17.1 | 21K69 | 2023-10-25 |
| 17.2 | 21K365 | 2023-12-11 |
| 17.3 | 21K646 | 2024-01-22 |
| 17.4 | 21L227 | 2024-03-07 |
| 17.5 | 21L569 | 2024-05-13 |
| 17.5.1 | 21L580 | 2024-05-21 |
| 17.6 | 21M71 | 2024-07-29 |
| 17.6.1 | 21M80 | 2024-08-19 |

tvOS 18.x :
| Version | Build | Sortie |
|---|---|---|
| 18.0 | 22J357 | 2024-09-16 |
| 18.1 | 22J580 | 2024-10-28 |
| 18.2 | 22K155 | 2024-12-11 |
| 18.2.1 | 22K160 | 2025-01-16 |
| 18.3 | 22K557 | 2025-01-27 |
| 18.3.1 | 22K561 | 2025-03-11 |
| 18.4 | 22L255 | 2025-03-31 |
| 18.4.1 | 22L261 | 2025-04-16 |
| 18.5 | 22L572 | 2025-05-12 |
| 18.6 | 22M84 | 2025-07-29 |

tvOS 26.x (pas de 19-25 : Apple a renuméroté 18 → 26 en 2025) :
| Version | Build | Sortie |
|---|---|---|
| 26.0 | 23J353 | 2025-09-15 |
| 26.0.1 | 23J362 | 2025-09-29 |
| 26.1 | 23J582 | 2025-11-03 |
| 26.2 | 23K54 | 2025-12-22 |
| 26.3 | 23K620 | 2026-02-11 |
| 26.4 | 23L243 | 2026-03-24 |
| 26.5 | 23L471 | 2026-05-11 |
| 26.6 | 23L773 | 2026-07-27 |
| **26.6.1** | **23L781** | **2026-10-26 — SIGNÉ, dernier du device** |

(+ les vieux builds encore signés : 13.4.8/17M61, 10.2.2/14W756. Pas de 18.7.x pour AppleTV5,3 : la ligne 18 s'arrête à 18.6 puis saute à 26.0.)

### 4.2 Preuves directes que tvOS 26.6.1 existe et embarque un kernel A8

Quatre voies indépendantes :

1. **ipsw.me** : `AppleTV5,3 — signed: 26.6.1/23L781` + URL CDN Apple.
2. **Page Apple Security Releases** (live) : « tvOS 26.6.1 — This update has no published CVE entries. — Apple TV HD and Apple TV 4K 1st generation — 26 Oct 2026 » (et pour la ligne : « tvOS 26 — Apple TV HD and Apple TV 4K (all models) — 15 Sep 2025 »).
3. **CDN Apple** (HEAD, sans téléchargement) : `HTTP/1.1 200 OK`, `Content-Length: 5269474064` (5,27 Go), `Last-Modified: Thu, 15 Oct 2026 20:55:07 GMT`, `Accept-Ranges: bytes` → le fichier `AppleTV26.6.1_23L781_Restore.ipsw` est bien servi par Apple.
4. **Extraction partielle du BuildManifest** (requêtes HTTP Range : ~300 Ko tirés du zip de 5,27 Go) — sortie exacte :

```
ProductVersion: 26.6.1
ProductBuildVersion: 23L781
Board: j42dap | Variant: Customer Erase Install (IPSW)
KernelCache: path=kernelcache.release.j42d
SupportedProductTypes: ['AppleTV5,3']
```

Et la liste des fichiers de l'IPSW contient la chaîne de boot complète pour j42d :
`kernelcache.release.j42d`, `Firmware/all_flash/DeviceTree.j42dap.im4p`, `Firmware/all_flash/LLB.j42d.RELEASE.im4p`, `Firmware/all_flash/iBoot.j42d.RELEASE.im4p`, `Firmware/all_flash/sep-firmware.j42d.RELEASE.im4p`, `Firmware/dfu/iBSS.j42d.RELEASE.im4p`, `Firmware/dfu/iBEC.j42d.RELEASE.im4p`.

### 4.3 Le kernel A8 le plus récent : Darwin 25.6.x (XNU-12377)

- **tvOS 26.6.1 (23L781) = Darwin 25.6.x.** Table Darwin (Wikipédia, corroborée par les dates de sortie Apple) : « 25.0.0 September 15, 2025 macOS Tahoe iOS 26 iPadOS 26 watchOS 26 tvOS 26 bridgeOS 10 » … « 25.6.0 July 20, 2026 macOS, iOS, iPadOS… 26.6 » — https://en.wikipedia.org/wiki/Darwin_(operating_system).
- Mapping XNU ↔ OS : issue GitHub https://github.com/br0adcast/qsh/issues/551 (8 nov 2026, table sourcée sur les tags `apple-oss-distributions`) : « 26.0 (`macos-260`) | `12377.1.9` … 26.2–26.5 | `12377.61.12` … `12377.121.6` » et « 15.6 | `11417.140.69` » (macOS 15.6/iOS 18.6 = Darwin 24.6.0). Donc **ligne 26.x = XNU-12377, et tvOS 18.6/22M84 = Darwin 24.6.0 (XNU-11417.140.69)**.
- Source la plus récente publiée de la ligne : tag `xnu-12377.121.6`, commit du **17 juin 2026** (API GitHub `apple-oss-distributions/xnu`). Apple n'a pas encore publié la source exacte du kernel 26.6/26.6.1 (xnu-12377.141.x à venir).
- **Réponse à « le dernier kernel dispo pour A8 = quel Darwin ? » : Darwin 25.6.x (XNU-12377, build tvOS 26.6.1/23L781, kernelcache.release.j42d)** — un kernel Apple deux générations plus récent que le dernier userspace iOS-like arm64 non-PAC (Darwin 24.7.x/18.7.12). Le kernel A8 précédent : tvOS 18.6 (22M84) = Darwin 24.6.0.

---

## 5. YouTube sur Apple TV HD / tvOS fin 2026 (contexte bonus)

- **L'app YouTube tvOS marche encore sur Apple TV HD fin 2026** : la page App Store live (7 déc 2026) exige « Nécessite tvOS 13.0 ou version ultérieure » et l'Apple TV HD tourne tvOS 26.6.1 → critère satisfait plusieurs fois.
- **tvOS 27 coupe le hardware, pas l'app** : MacRumors, 14 sept 2026 — https://www.macrumors.com/2026/09/14/tvos-27-drops-support-for-two-apple-tv-models/ : « The two Apple TV models that are compatible with tvOS 26 but not tvOS 27 are the **Apple TV HD** from 2015 and the **Apple TV 4K (1st generation)**… » ; AppleInsider, 9 juin 2026 — https://appleinsider.com/articles/26/06/09/for-the-first-time-in-four-years-tvos-cuts-off-some-older-apple-tv-hardware : « Apple TV HD, introduced in 2015, and the first-generation Apple TV 4K, introduced in 2017, are no longer eligible for the update. » ; page Apple Security Releases : « tvOS 27.2 — Apple TV 4K 2nd generation and later — 26 Oct 2026 ».
- Précédent rassurant : quand YouTube a tué l'app Apple TV 3e gén (2021), AppleInsider notait que « Current Apple TV devices, specifically **Apple TV HD and Apple TV 4K, are unaffected** by the change » (https://appleinsider.com/articles/21/02/04/youtube-to-discontinue-third-gen-apple-tv-channel-in-march). Après l'annonce tvOS 27, un user Reddit résume : « The 3rd generation Apple TV had its last os update in 2019 and YouTube stopped supporting it 2 years later. **It'll still work fine on 26** » (https://www.reddit.com/r/appletv/comments/1u0o0wi/tvos_27_drops_support_for_two_apple_tv_models/).
- État de marche en 2026 : bugs connus sur tvOS 26 (thread support.google.com « YouTube playback delay and black screen on Apple TV since tvOS 26 » — https://support.google.com/youtube/thread/375442883), mais l'app fonctionne (r/appletv, 2026 : « Installed all my favorite apps 3 hours back and YouTube is working perfectly » — https://www.reddit.com/r/appletv/comments/1xv6zzc/).
- **YouTube Music n'existe pas sur tvOS** (pas de section Apple TV sur sa page App Store, §1.2) → pour le critère « YTM » sur A8, il n'y a PAS de précédent Apple TV.

---

## 6. Fallback web : Safari / m.youtube.com sur iOS 15/16 (et 12)

- **iOS 15/16 : le web YouTube marche en 2026.** Témoignage Reddit (nov 2026, iPhone 7 sous 15.7.6) : « **Use YouTube in Safari (m.youtube.com works fine)** • Try "Request Desktop Site" if the mobile site glitches » — https://www.reddit.com/r/ios/comments/1qn1ggo/. C'est aussi le fallback que la presse et Google recommandent pour les vieux devices : PhoneArena — « Simply open the Safari mobile browser or another mobile browser and head to m.youtube.com » (https://www.phonearena.com/news/certain-iphone-ipad-ipod-touch-models-lose-access-to-you-tube-app_id171028) ; doc Google — « …visit m.youtube.com in your mobile browser » (support.google.com/youtube/answer/6098135).
- **Limites du web (documentées)** :
  - **PIP** : YouTube désactive le PIP natif dans Safari iPhone pour le contenu non-Premium ; historiquement le contournement iOS 14 a été coupé (« This was a Safari web-player behavior, not a new YouTube background-play feature. Contemporary reporting on September 18, 2020, said the mobile-site method had stopped… » — documentarytube.com) ; il faut une extension (PiPifier — « adds Picture in Picture support for almost all web videos, including YouTube », apps.apple.com) ou le mode Desktop. Sur iPad/Mac en revanche « Safari for iPad and Mac supports PiP on websites that use HTML5 » (idownloadblog).
  - **DRM** : le web mobile ne donne pas le contenu Premium/loué ; la lecture libre reste en HTML5 (pas de Widevine requis sur iOS : tout est WebKit). Pour le critère « YouTube fonctionnel » basique, ça suffit.
  - **Connexion Google** : Safari est un navigateur supporté par Google (« it lists Chrome, Safari, Firefox, Opera and Edge » — thedroidguy, 2026 ; doc support.google.com/accounts/answer/7675428), **mais** sur des WebKit très anciens le message « this browser or app may not be secure » (disallowed_useragent) apparaît dans certains flux — sur iOS 12 c'est le principal mur du fallback web (signalements récurrents), sur iOS 15/16 ça passe.
  - **iOS 12.5.8 spécifiquement** : l'app v18.x (dernière compatible) « still works » pour la lecture (r/iOS12, 2024, lien §2.3), mais Dashpadd (déc 2026) est plus pessimiste sur l'expérience (« What it won't do is current Netflix, YouTube or banking apps »). Le web y est dégradé (WebKit 2018 + connexion Google incertaine). Ne pas bâtir le critère final dessus.

---

## 7. Notes de compatibilité : apps universelles, iPadOS-like, slices arm64

- **YouTube = UNE app universelle** iPhone + iPad + Apple TV (même App Store id 544007664 ; la page liste les trois plateformes avec leurs minima). **YTM = universelle** iPhone + iPad (+ Apple Watch), PAS tvOS. Il n'existe donc pas de « YouTube iPad » distinct : sur un port « userspace iPadOS sur iPhone », c'est le même IPA qui s'installe — la décision d'installation se fait sur (a) la version d'OS **déclarée** (SystemVersion.plist) et (b) la classe d'appareil vue par l'App Store (deviceClass/MobileGestalt — sur un port basé sur la DeviceTree n61ap, le device reste déclaré « iPhone », ce qui n'empêche pas l'installation d'une app universelle).
- **Le YouTube actuel contient forcément du arm64 non-PAC** : l'app exige « iPadOS 17.0 » et les plus vieux iPad sous iPadOS 17 sont des **A10** (l'iPad 5e gén/Pro 9,7/Pro 12,9 gén 1 — A9/A9X — sont plafonnés à 16.7.16 : Security Releases, citation §3 ; ils ont été coupés à iPadOS 17). iPadOS 18 maintient l'iPad 7 (A10) jusqu'à 18.7.12. Donc l'IPA YouTube v21.49.5 est compilée pour arm64 non-PAC (A10), en plus de l'arm64e.
- **MAIS arm64 ≠ garantie A8** : un binaire arm64 ciblant A10 peut utiliser des instructions ARMv8.1 (LSE, CRC) que l'A8 (ARMv8.0) n'a pas. La SEULE slice YouTube garantie compatible A8 est la **slice tvOS** de l'app (exigée par l'Apple TV HD, A8). À garder en tête pour un port : le test de vérité, c'est de lancer la slice iOS sur l'A8, pas de présumer.
- **La ligne 26 ne contient plus AUCUN arm64 non-PAC** : iPadOS 26 = « iPad 8th generation and later » (A12+) et iOS 26 = « iPhone 11 and later » (A13+ pour la 11 ; tout arm64e) — Security Releases. **iPadOS 18.7.12 (22H390) = le dernier userspace Apple arm64 non-PAC** jamais livré.
- **YTM suit exactement les mêmes contraintes** (même plancher 17.0, même logique iPad A10).

---

## 8. Ce que ça implique pour la stratégie (quelle version d'iOS-like viser)

1. **Le plancher est « iOS 17 déclaré », pas « iOS 17 réel ».** L'App Store ne vérifie que la version déclarée + l'identité du device. Une base **18.7.12/22H390** (userspace iPad 7e gén, arm64 non-PAC, A10) passe le plancher YouTube/YTM actuel (17.0) ET reste signée/mise à jour par Apple (18.7.12 sorti le 9 nov 2026). Une base 16.7.16 ne passe plus l'installation fraîche depuis août 2026 (YouTube v21.3x) et octobre 2026 (YTM) ; une base 13.7/14.8/15.8 est déjà hors-jeu.
2. **Un « iOS 26-like » userspace est impossible** : plus aucune slice arm64 non-PAC dans la ligne 26 (§7). En revanche le **kernel A8 Darwin 25.6.x existe** (tvOS 26.6.1, §4) — donc l'architecture optimale est un mix : **kernel tvOS 26.6.1 j42d (Darwin 25.6, le plus récent qui existe pour T7000) + userspace iPadOS 18.7.12 (Darwin 24.7, dernier arm64 non-PAC)**, exactement la classe de mélange cross-versions que refract pratique déjà.
3. **Le critère final est déjà prouvé sur T7000 stock** : l'Apple TV HD (A8, CPID 28672 identique à l'iPhone 6) exécute aujourd'hui l'app YouTube tvOS en Wi-Fi/audio/GPU sur tvOS 26.6.1. YouTube Music n'a pas d'équivalent tvOS — pour YTM sur l'iPhone 6, il faudra passer par l'app iOS universelle (base 18.x) ou le web.
4. **Contournements si on reste sur une base ≤16.7** : (a) mécanisme « dernière version compatible » — YouTube v21.30.x max (gelé, plus de mises à jour, Google peut couper) ; (b) m.youtube.com (fonctionne mais PIP/DRM/sign-in limités, §6). Fragiles tous les deux.
5. **RAM** : rappel que l'Apple TV HD (A8) a 2 Go ; l'iPhone 6 en a 1. Le kernel Darwin 25.6 tourne sur A8, mais YouTube iOS + App Store dans 1 Go reste le risque majeur (déjà documenté dans le verdict principal).
6. **Ordre de grandeur temporel** : les planchers Google montent d'un cran tous les ~12-18 mois (12→14 en 2022/23, 15 en mi-2024, 16 en mi-2025, 17 en août 2026). Une base « déclarée 17+ » (18.7.12) a donc de la marge jusqu'à ~2027-2028, mais le web (m.youtube.com) reste le filet de sécurité ultime, gratuit en exigences d'OS.

---

## Résumé (10 lignes)

1. **YouTube v21.49.5 et YTM v9.49 (sorties le 6 déc 2026) exigent iOS/iPadOS 17.0** — vérifié API iTunes + pages App Store FR et US (bundles réels : `com.google.ios.youtube`, `com.google.ios.youtubemusic`).
2. **iOS 16.7 ne suffit plus depuis août 2026** (YouTube v21.3x) ; iOS 15.8 depuis mi-2025 ; iOS 12 depuis 2023. Docs Google : contradictoires et à la traîne (« iOS 12 or later » / « iOS 14 or later »).
3. **L'App Store fonctionne encore sur 12.5.8/15.8/16.7 fin 2026**, et Apple a **réémis iOS 12.5.8 le 26 jan 2026** (refresh de certificats « past 2027 »). Le mécanisme « dernière version compatible » est officiel et actif (soumettre l'app à l'historique d'achats depuis un device moderne).
4. **Dernières versions signées** : iPhone 6/6 Plus 12.5.8 (16H88) ; iPhone 6s/iPad mini 4 15.8.8 (19H422) ; iPhone 8 Plus 16.7.16 (20H392) ; iPad 7/iPhone XR 18.7.12 (22H390, 9 nov 2026) ; Apple TV HD **tvOS 26.6.1 (23L781, 26 oct 2026)**.
5. **L'Apple TV HD = A8/T7000 (CPID 28672, comme l'iPhone 6)** et a reçu tvOS 9.0 → 26.6.1 ; tvOS 27 (sept 2026) la coupe — 26.6.1 est définitivement son dernier.
6. **Le kernel A8 le plus récent = tvOS 26.6.1, Darwin 25.6.x, XNU-12377** (kernelcache.release.j42d prouvé par extraction partielle du BuildManifest sur le CDN Apple ; boot chain j42d complète : LLB, iBoot, iBSS/iBEC, sepOS).
7. **YouTube tvOS marche encore sur Apple TV HD** (« Nécessite tvOS 13.0 ou version ultérieure ») — le critère YouTube est donc **déjà satisfait sur du matériel A8 stock**, aujourd'hui. YTM n'a pas d'app tvOS.
8. **m.youtube.com reste utilisable sur Safari iOS 15/16 en 2026** (« works fine ») avec limites : PIP bridé, pas de contenu Premium, connexion Google incertaine sur WebKit très vieux (iOS 12).
9. **Stratégie** : viser un port **déclarant ≥ iOS 17**, idéalement base userspace **iPadOS 18.7.12** (dernier arm64 non-PAC d'Apple, A10) + kernel **tvOS 26.6.1 j42d** (Darwin 25.6). Un « iOS 26-like » userspace est impossible (plus de slices arm64 non-PAC dans la ligne 26).
10. Caveat de compat : la slice iOS de YouTube actuel est garantie arm64 non-PAC **au mieux pour A10** (ARMv8.1) — seule la slice tvOS est garantie A8 ; le test réel sur l'A8 (LSE/CRC) restera à faire.
