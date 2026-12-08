# RAPPORT-STORAGE — audit des coupes + modèle de stockage RÉEL du mix 18 (n61, 16 Go)

**Mission mix18-STORAGE.** Toutes les mesures sont faites sur les dmgs 16 réels montés en lecture seule
(`hdiutil attach -readonly`) : rootfs D21 16.7.16 `087-86694-044.dmg`, cryptex SystemOS `087-86588-047.dmg`,
AppOS `087-86715-047.dmg`, et le dyld cache 16 re-signé 4K extrait (`ipsw/cache/derived/ios16-20H392/dyld4k/`).
Outils d'audit livrés : `mix18/storage/tools/scan_dyld.py` (attribution string→image) et `dyld_context.py` (contexte).
Toute affirmation sur le 18 sans binaire en main est marquée **[H]** = hypothèse, à vérifier au décryptage M3.

---

## 0. Correction des prémisses héritées (à lire en premier)

**La référence empirique « le 16 occupe 6,96 GiB » est fausse.** Le 6,96 GiB de la « table Phase 2 »
(`notes/j3-install.log:4494`, « Table AVANT: … s4 SystemB(13.7,6.96G) ») est l'**ancien port 13.7**
(mesuré à l'install j2 : `notes/j2-install.log:1441` « s4 SystemB … used 6.96GiB »), supprimé en Phase 2
avant d'installer le 16. Le port **16.7.16** installé par j3 occupe **s4 = 8,10 GiB**
(`notes/j3-install.log:4851` : « s4 System16-1 … 已用 8.10GiB », idem :4861 après set_roles),
et s6 Data16-1 = **623,11 MiB** à l'install (`j3-install.log:4853`).

Conséquences en cascade, toutes vérifiées :
- `rapports/optimisation-n61-1gb.md` §3 estimait System16 ≈ 6,8 Gio (4,9 rootfs + 1,9 dyld) → **réel 8,10 GiB** (+1,3 Gio d'écart).
- `mix18/compat/RAPPORT-COMPAT.md` §8 estimait System18 vanilla ≈ 9,9–10,0 Gio → mon modèle (§2, ancré sur les 8,10 mesurés) donne **≈ 11,56 GiB [10,96–12,13]**.
- Les « coupes 2,3–2,9 Gio suffisent pour que Data18 respire » du compat ne tiennent plus : cf. §3.

Autres corrections d'héritage vérifiées cette fois-ci **exactes** : LinguisticData 616 Mo/526 Mo coupés ✓,
RequiredByOs 337 Mo ✓, UpdateBrain 161,5 Mo ✓, Health 109 Mo ✓, NanoTimeKit ~33 Mo ✓, Assistant 19,7 Mo ✓,
`.symbols` ~590 Mo ✓ (592 019 456 o apparents). Deux claims hérités sont en revanche **mal étiquetés** :
« staged apps coupe ≈ 290 Mo » (réel : 305 Mo, le stub `MobileStore.app` ne fait que 224 K) et
« fonts CJK CoreAddition+LanguageSupport 210,7 Mo » (réel : CoreAddition = **95,6 % de police emoji**,
le CJK = `LanguageSupport/PingFang.ttc` seul, 74,3 Mo — détails §1.5).

Unités : Go = 10⁹ o, Gio/MiB = 2ⁿ. Le dmg D21 = 4 723 392 522 o = 4 503,5 MiB = 4,40 GiB (4,72 Go décimaux).

---

## 1. Livrable 1 — Audit de dépendances des coupes (rootfs D21 16 monté)

Méthode : pour chaque cible — contenu réel (`du` physique, ce qui atterrit sur la NAND car le flow
`deploy_path` préserve la compression Apple, `core/decmpfs.py` + `core/ramdisk.py:489`), références croisées
(literal path strings du dyld cache 16 avec attribution image+offset ; 491 plists launchd du rootfs scannées :
**aucune** ne référence un chemin de coupe — les clients construisent les chemins à l'exécution), et effet premier boot.

### 1.1 `System/Library/PreinstalledAssetsV2/RequiredByOs` — 345 648 KiB = 337,5 MiB physiques

**Ce que c'est (prouvé).** Un catalogue d'assets **MobileAsset préinstallés sur le volume Système**, marqués
`__RequiredByOS` dans leur `Info.plist`. Exemple mesuré
(`RequiredByOs/com_apple_MobileAsset_SharingDeviceAssets/5624895d9be6fb9cc4a2372b71a65555ca193241.asset/Info.plist`) :
`CFBundleName = AirPodsPro1_2-CL_0-v2`, `MobileAssetProperties = {__RequiredByOS: true, CL: 0, ProductType: AirPodsPro1,2-v2}`.
Contenu : des `.mov`/`.png` de cartes d'appairage AirPods. Les 14 sous-répertoires (KiB physiques mesurés) :

| Asset type | KiB | Nature (contenu mesuré) |
|---|---|---|
| SharingDeviceAssets | 156 584 | cartes d'appairage AirPods (vidéos/PNG UI) |
| ContextKit | 78 372 | assets de contexte proactif |
| VoiceServices_VoiceResources | 39 128 | voix TTS |
| VoiceServices_CustomVoice | 38 412 | 14 voix dont « Daniel » fr-FR |
| VoiceTriggerAssets | 13 540 | « Hey Siri » |
| LanguageDetectorAssets | 9 344 | détection de langue (NLE) |
| GeoPolygonDataAssets | 5 492 | géopolys (Cartes) |
| SpeakerRecognitionAssets | 3 232 | empreinte vocale |
| GameController_DB1 | 984 | manettes |
| **CoreLocationConfig** | **512** | 391 mini-assets `EmergencyLocation` |
| MobileBluetoothAssets / SpeechEndpoint / MXLongFormVideo / VoiceTriggerHS | 48 | divers |

**QUI le référence — la machine à états, preuve complète.** Le path littéral
`/System/Library/PreinstalledAssetsV2/RequiredByOs` est câblé dans **6 images** du dyld cache 16 :
- `MobileAsset.framework` @0x1aaa574af (subcache .13, off 0x15db4bf), accolé à
  `/private/var/MobileAsset/PreinstalledAssetsV2/InstallWithOs` (@0x1aaa574e1, le catalogue côté Data) et
  `com.apple.MobileAssetError.Download` (@0x1aaa57461) — la constante d'erreur du repli réseau ;
- `/usr/lib/libmobileassetd.dylib` @0x1c507e73b (.21) ;
- `Sharing.framework` @0x1a1dc7cca (.09), `MetadataUtilities` @0x1a04a4051 (.09),
  `SoftwareUpdateCore` @0x1d0eeb6d6 (.25), `UARPiCloud` @0x1f541fdc1 (.33).

La machine à états dans libmobileassetd (strings contiguës @0x1c5088c0b–0x1c5088c63) :
`MAUnknown, MANotPresent, MAInstalled, MAInstalledNotInCatalog, MADownloading, MARequiredByOs, MAInstalledWithOs`,
et les messages XPC `MA_QUERY_ASSET_TYPE, MA_DOWNLOAD_METADATA, MA_DOWNLOAD_ASSET, MA_PURGE_ASSET`
(@0x1c5088c99+). **`MARequiredByOs` est un ÉTAT de catalogage, pas une dépendance de boot** : un asset absent
est simplement `MANotPresent`, le client reçoit l'état et bascule sur `MA_DOWNLOAD_ASSET` (download réseau vers
`/private/var/MobileAsset/AssetsV2/…` sur Data — path string @0x1c507e7e9).

**Lancement** : `com.apple.mobileassetd.plist` = services Mach à la demande (aucun `RunAtLoad`), plus une
activité xpc `auto-asset-scheduler` (Delay 57 600 s, priorité Maintenance). Pas deplist ne référence le chemin.

**Réponse à la question du propriétaire — RequiredByOs n'est NI SSV NI firmware staged NI requis au boot.**
C'est le stock à froid d'assets « fournis avec l'OS » pour éviter un téléchargement au premier usage ; le drapeau
`__RequiredByOS` (+ `__AssetDefaultGarbageCollectionBehavior: NeverCollected`, mesuré dans les deux Info.plist
cités) dit juste au ramasse-miettes de mobileassetd « ne pas purger ». La suppression ne casse **ni le boot, ni
une mise à jour** (OTA mort de toute façon sur le port, cf. 1.4) ; elle déclenche au pire des re-téléchargements
**si les daemons clients tournent** — le claim du rapport optimisation §3 « couper les deux ensemble » est
donc **confirmé** : les VoiceTrigger/VoiceResources/CustomVoice/SpeakerRecognition sont demandés par
`assistantd`/`corespeechd` (cf. §4 du rapport optimisation), et la leçon 14.md:66 est mesurée (MobileAsset 0,9 GiB
remplissait la partition Data). Couper les assets SANS couper ces daemons = re-download garanti.

**Sur CoreLocationConfig (512 KiB)** : les 391 assets ciblent des listes d'appareils (iPhone9,3/9,4, iPhone8,1/8,2,
iPad8,x, Watch…, plus ~16 « Generic »). **Aucun ne vise iPhone7,2 (n61)** — vérifié asset par asset. Le « garder par
précaution » du rapport optimisation est inutile sur ce hardware ; je recommande de couper le répertoire entier
(337,0 MiB) — garder CoreLocationConfig ne coûte que 512 KiB si on préfère la prudence.

**Projection 18 [H]** : même mécanisme (MobileAsset existe depuis iOS 11 ; le path `PreinstalledAssetsV2` est
inchangé en 18 — à re-confirmer par strings au M3). Taille 18 estimée ≈ 440 MiB [370–505] (croissance ×1,3 [1,1–1,5]).
Les assets J171 cibleront des iPad — toujours rien pour iPhone7,2.

### 1.2 `System/Library/LinguisticData` — 630 532 KiB = 615,8 MiB physiques (978 849 KiB logiques)

87 entrées : 2 répertoires de scripts (`Cyrl` 16 K, `Latn` 240 K), `Info.plist`, et 84 bundles
`RequiredAssets_ll.bundle`. Garder `RequiredAssets_en.bundle` (66 196 KiB) + `RequiredAssets_fr.bundle`
(25 276 KiB) → **coupe = 539 060 KiB = 526,4 MiB** (claim optimisation §3 exact ✓). Plus gros : zh-Hans 64,4 MiB,
zh-Hant 43,3, ja 39,0, yue 36,4, es 32,9, de 32,0.

**Référence** : `TextInput.framework` construit le path littéral `/System/Library/LinguisticData`
@0x18fa65f9b (subcache .05), au milieu des noms de langues (Slovenian, Croatian…). Lexicon/LanguageModeling/
CoreNLP chargent les données de lemmatisation par langue (`Lexicon.framework` référence par contre le
*framework* `…/PrivateFrameworks/LinguisticData.framework/LinguisticData` @0x19ccf7868 — distinct du
répertoire de données, ne pas confondre). Effet de la coupe hors en/fr : clavier/lemmatisation/NLE des autres
langues cassés ; **en/fr intacts**. Dégradation silencieuse, pas de crash (les bundles sont chargés à la demande
par langue).

**Précédent empirique du projet [E]** : `repos/refract/docs/n56/14.md:66` — « 第 94 轮实测 System14 占 8.09 GiB
（`LinguisticData` 手工裁过，原版约 760 MB） » : le port 14 tourne **depuis des dizaines de rounds avec
LinguisticData taillé à la main**. C'est la coupe la mieux prouvée de la liste.

**Projection 18 [H]** : le répertoire existe à coup sûr (TextInput/CoreNLP y sont toujours). Coupe 18 estimée
≈ 685 MiB [580–790].

### 1.3 `private/var/staged_system_apps` — 312 560 KiB = 304,9 MiB physiques

32 apps (liste mesurée : Bridge 77,2 MiB, Maps 52,5, FindMy 41,7, Books 26,8, Music 17,1, Freeform 13,1,
MobileNotes 12,7, Podcasts 10,4, Fitness 7,4, Weather 6,2, Reminders 6,1, Home 4,8 … et **MobileStore.app = 224 KiB**).
Claim optimisation : « couper tout sauf MobileStore ≈ 290 Mo » — le vrai chiffre est **305 Mo** (l'erreur va
dans le bon sens : on garde 224 KiB de stub inutile). **Le vrai App Store est `/Applications/AppStore.app`
(16 337 KiB), pas le stub staged** : on peut couper les 32 apps sans perdre l'App Store.

**Référence** : une seule image du cache porte le path : `InstalledContentLibrary.framework`
`'private/var/staged_system_apps'` @0x1b12492ca (subcache .15), dans le même bloc que
`'System/Library/AppPlaceholders'` (@0x1b1249266), `'System/Library/AppSignatures'`,
`'System/Library/disableSystemAppDeletion'` — c'est la bibliothèque d'énumération utilisée par
appstored/installd pour *installer* les apps système « désinstallables » vers les conteneurs Data.
Aucune plist launchd ne référence le chemin (491 scannées). Effet de la coupe : **rien ne s'installe**,
les icônes placeholder (`System/Library/AppPlaceholders`, 8 368 KiB, conservé) restent ; pas de crash attendu
(énumération d'un répertoire absent = liste vide — le code gère `MANotPresent`-style ; à confirmer au premier
boot M4 en regardant les logs appstored/installd).

**Preuve que le répertoire n'est pas magique** : le port 13.7 **écrit dedans** à l'install
(`repos/n61-patcher/patches/impl/rootfs/phone_ui.py:99` itère `("Applications", "private/var/staged_system_apps")`)
et boote. Précédent d'écriture ✓ ; pas de précédent de répertoire vide → vérif premier boot.

**Projection 18 [H]** : iPad 18 stage probablement plus (iWork, plus d'apps système) : coupe 18 estimée
≈ 550 MiB [335–780] — **à mesurer au M3, c'est l'incertitude n°1 des coupes rootfs**.

### 1.4 `usr/standalone/update` (« UpdateBrain ») — 165 396 KiB = 161,5 MiB physiques

Contenu mesuré : `ramdisk/arm64SURamDisk.dmg` (113 246 235 o = la « Software Update ramdisk », le cerveau
d'application OTA), `Mav17.Release.bbfw` (34 132 850 o, firmware baseband **Qualcomm du D21/iPhone 8 Plus**),
`ICE17.Release.bbfw` (20 118 789 o), `all_flash/*` (batterycharging/glyphplugin/recoverymode/liquiddetect —
assets de restauration, ~1,8 MiB).

**Références** : le path littéral `/usr/standalone/update` n'apparaît qu'**une fois** dans tout le dyld cache :
@0x1d3e8103b (subcache .25, plage libParallelCompression.dylib), noyé dans des strings de machinerie de
mise à jour (`'missing MTM/SIZ/CKS/FLG/DEV field'`, `'tree_ptr'`, `'storeBlock'`, `'PatchCache update not expected'`,
`'DIDIFF10 header'` = parseur/patch OTA). La string `'arm64SURamDisk'` : **0 hit** dans tout le cache — aucun
processus de boot ne connaît ce nom ; il n'est référencé que par les manifests d'update au moment d'un OTA.
Les strings « UpdateBrain » du cache sont ailleurs : les classes ObjC `SUCorePolicyUpdateBrain` etc.
(SoftwareUpdateCore, subcache .01 @0x18215607c) et les types MobileAsset `com.apple.MobileAsset.*UpdateBrain`
(@0x1aaa577c1) — la machinerie OTA, morte sur le port (aucun build signé par Apple pour un frankenbuild).

**La chaîne critique n'y touche pas (preuve)** : le firmware baseband **exécuté** par le n61 est greffé par
`rootfs.baseband_firmware` vers `usr/standalone/firmware/Baseband/Mav10` + `usr/local/standalone/firmware/Baseband/Mav10`
(`patches/n56/shared/impl/rootfs/baseband_firmware.py:21-22`), depuis le snapshot 16H88 du device — pas depuis
`usr/standalone/update` (qui contient le Mav17 du donneur D21, matériellement inutile sur n61). Le reste de
`usr/standalone` (firmware SLAM/SmartIO T7000/nfrestore, 4 460 KiB) est **conservé**.

Effet premier boot : **rien** — c'est l'état « pas d'OTA staged » d'un appareil Apple ordinaire ;
`softwareupdated` conclut « no staged update ». Coupe la plus sûre de la liste après LinguisticData.
**Projection 18 [H]** : ≈ 210 MiB [180–240].

### 1.5 `System/Library/Fonts` — coupe « CJK » héritée à corriger

Mesures : `CoreAddition` = 139 680 KiB dont **`AppleColorEmoji-160px.ttc` = 133 512 KiB (95,6 %)**,
Keycaps.ttc 1 600, KeycapsPad.ttc 860, PhoneKeyCaps.ttf 380, + ~3,4 MiB de latines.
`LanguageSupport` = 76 048 KiB = **un seul fichier, `PingFang.ttc`** (CJK).

**Références** : `libGSFont.dylib` (FontServices, subcache .09) porte le path en dur
`/System/Library/Fonts/CoreAddition/AppleColorEmoji-160px.ttc` @0x19f1c6b12, avec les noms PostScript
`AppleColorEmoji` et les tables `__HiddenFonts`/`__PSToFileName` ; `libGSFontCache.dylib` (subcache .35) porte
en dur `/System/Library/Fonts/LanguageSupport/PingFang.ttc` @0x1fd138ac6 et
`/System/Library/Fonts/CoreAddition/PhoneKeyCaps.ttf` @0x1fd138a92.

Verdict : le claim « fonts CJK optionnelles 210,7 Mo » mélange deux coupes de nature différente :
- **PingFang.ttc (74,3 MiB)** : tofu sur texte CJK (commentaires YouTube) — dégradation assumée possible ;
- **AppleColorEmoji (130,4 MiB)** : **l'emoji système, référencé en dur par libGSFont** — la couper fait des
  tofu sur les emoji partout (titres, boutons, clavier). Risque UX élevé pour un appareil YouTube → ne couper
  qu'en dernier recours ;
- **Keycaps/PhoneKeyCaps (~2,8 MiB) : NE PAS COUPER** (glyphes du clavier, path en dur).
**Projection 18 [H]** : PingFang ≈ 95 MiB [80–110], emoji ≈ 165 MiB [140–190].

### 1.6 Autres cibles de la liste héritée

| Cible | KiB phys | Contenu mesuré | Référence / effet |
|---|---|---|---|
| `System/Library/Health` | 111 948 | Assets UI Santé 73 420 + FeedItemPlugins 37 988 | plugins chargés à la demande par HealthKit/HealthUI ; coupe = app Santé morte (voulu, §2 du rapport optimisation). [H] 18 : ≈ 140 MiB |
| `System/Library/NanoTimeKit` | 33 600 | FaceBundles 31 756 (cadrans Watch) + ComplicationBundles 1 848 | sans montre, aucune lecture ; [H] 18 : ≈ 42 MiB |
| `System/Library/Assistant` | 20 180 | FlowDelegatePlugins 17 028 (plugins de flux Siri) | coupler aux coupes assistantd (§2 optimisation) ; [H] 18 : ≈ 25 MiB |
| `Applications/` extras | SharingViewService 23 748, GameCenterWidgets 7 748, HDSViewService 6 580, DiagnosticsService 5 016 | services XPC à la demande | client → erreur XPC propre, pas de crash ; gain 43 MiB — post-validation. **Garder : Setup.app 27 972 (activation), AppStore.app 16 337, InCallService, MobilePhone** |
| Wallpapers HEIC | **6 592** (`/Library/Wallpaper`) + ProceduralWallpaper 4 136 | iOS 16 = murs **procéduraux** + thumbnails | **pas un gisement sur 16/18** (les HEIC volumineux sont une époque iOS 12/13). CarPlayUIServices.framework (26 216 KiB, wallpapers CarPlay inclus) est couvert par la liste B |
| `.symbols` dyld | 567,9 MiB apparents (578 144 KiB) / 123,4 MiB physiques dans le dmg | décrypté : **decmpfs type 14** (LZFSE — mesuré via getxattr) → non préservable par `VERIFIED_TYPES={4,9}` → streamé **non compressé** puis `rm` par `dsc_deploy.py:17` | déjà dans le flow 16 ✓ ; le claim « ~590 Mo » est exact en octets NAND. **Nouveau pour 18** : le transitoire grossit (§2.3) |

**Gisements supplémentaires trouvés (mesurés, absents de la liste héritée)** — PrivateFrameworks, KiB phys :
MediaAnalysis 230 520 (analyse vidéo Photos), TextToSpeechMauiSupport 76 548 (voix Siri), TextRecognition 66 808
(Live Text), CVNLP 63 944, CameraEffectsKit 58 184, AvatarKit 56 564 (Memoji), NanoUniverse 41 488 (Watch),
ARKitCore 33 640, CoreHandwriting 29 448, NanoTimeKit.framework 28 296, CarPlayUIServices 26 216 —
**total liste B = 711 656 KiB = 695,0 MiB** (16). Tous sont des répertoires de **ressources** de frameworks dont
le code vit dans le dyld cache : ressources absentes = fonctionnalité morte, pas de crash de boot attendu.
MAIS chacun nécessite la vérification « qui charge ce bundle » avant coupe (audit individuel au M3/M4 —
je ne les déclare pas prouvés). À ne PAS couper : SFSymbols 197 836 (icônes UI partout), CoreUI/AppFonts,
Audio 55 484 + /Library/Audio 16 936 (critère audio), VisageHRTF 24 700 + HeadphoneConfigs 21 608 + GPUCompiler
21 952 (audio/Metal), usr/libexec 87 736.

---

## 2. Livrable 2 — Modèle de stockage RÉEL (compression APFS préservée)

### 2.1 Le mécanisme (code + log)

`deploy_path` (`core/ramdisk.py:489`) découpe chaque arbre en (a) fichiers **non** compressés → flux tar
(octets logiques) et (b) fichiers Apple-compressés préservés tels quels via `core/decmpfs.py` (types 4/9
seuls, `VERIFIED_TYPES` @decmpfs.py:27 ; les autres types — ex. **14/LZFSE du .symbols** — retombent en tar
**décompressé**). Preuve dans `j3-install.log` : compteur rootfs **2 891 MiB** (tar, :4590) puis phase
« 压缩文件 125455 » (les payloads compressés), puis cryptex **3 203 MiB** (tar, :4660) et stats
`n56-decmpfs: 6/31 files` (:4661-4662) — le cryptex n'a que 37 fichiers compressables.

### 2.2 Reconstitution empirique du 16 (tout mesuré)

| Partie sur s4 | MiB | Source |
|---|---|---|
| Contenu rootfs D21 (physique = tar 2 891 + decmpfs ~1 971) | 4 862,6 | `du -k` monté = 4 979 344 KiB |
| Sous-caches dyld patchées | 2 641,4 | extraits 3 194,1 − .symbols 567,9 + re-sign 4K **+15,2** (mesuré octet/octet orig vs dyld4k) |
| Reste cryptex (stubs swift etc.) | 9 | log 3 203 − 3 194,1 |
| AppOS | 4,4 | `du` monté |
| Extras install (baseband 51, KC 19,7, dup preboot ~5, factorydata, apticket…) | ~85 | j3 log (déjà envoyé 51/51 MiB qdsp6sw.mbn) |
| **Overhead péri-volume APFS (résidu : inodes, B-trees, xattrs/forks des 125 455 fichiers decmpfs, arrondi 4K)** | **~692** | 8 294,4 − Σ = résidu |
| **Total = s4 mesuré** | **8 294,4 = 8,10 GiB** | `j3-install.log:4851` ✓ |

Le modèle recolle à ±0 avec la mesure. Population rootfs : **179 259 fichiers**, physique 4 862,6 MiB vs
apparent 7 671,6 MiB (compression Apple ×0,63 ; 125 455 fichiers = 70 % compressés).

**Les ratios empiriques (base de la projection)** :
- rootfs : contenu déployé / dmg = 4 862,6 / 4 503,5 = **×1,080** (le dmg ULFO ne gagne presque rien sur un contenu déjà compressé) ;
- cryptex : contenu logique / dmg = 3 194,1 / 2 611,1 = **×1,223** (les sous-caches dyld sont brutes dans le volume — partiellement decmpfs dedans — et le dmg les compresse ~22 %) ;
- overhead : **3,8 KiB/fichier** (~692 MiB / ~182 k fichiers) ;
- transitoire install : le .symbols atterrit **non compressé** avant d'être effacé.

### 2.3 Projection System18 (même mécanisme, decmpfs préservé)

Entrées M0 (`mix18/m0/RAPPORT-M0.md` §1) : rootfs dmg 6 845 104 128 o = 6 528,2 MiB ; cryptex
3 963 617 280 o = 3 777,3 MiB ; AppOS 16 777 216 o.

| Partie | 18 central (MiB) | Intervalle | Détail |
|---|---|---|---|
| Contenu rootfs | 7 050 | [6 724–7 377] | 6 528,2 × 1,080 |
| Sous-caches dyld | 3 828 | [3 696–3 956] | 3 777,3 × 1,223 = 4 621 logique − .symbols ~818 [H : 17,7 % du logique, comme le 16] + re-sign ~25 [H] |
| Reste cryptex + AppOS | 30 | — | ~15 + ~15 |
| Extras install | 85 | — | même flow |
| Overhead péri-fichier | 850 | [700–1 010] | 3,8 KiB × 210–240 k fichiers [H] |
| **System18 vanilla (après .symbols du flow)** | **≈ 11,56 GiB** | **[10,96–12,13]** | |

**Le pic transitoire d'install** (avant effacement du .symbols, comme le flow 16 l'a fait) :
7 050 + 4 621 + 30 + 85 + 850 ≈ **12,6 GiB > 10,36 disponibles → ENOSPC garanti mi-install si le flow 18
recopie le flow 16 tel quel.** (Pour mémoire, le 16 a picqué à ~8,6 GiB < 10,35 ✓ — c'est pour ça que j3 est passé.)

### 2.4 Pourquoi le compat §8 (9,9–10,0 Gio) était bas, erreur par erreur

| Écart compat §8 | Cause | Effet |
|---|---|---|
| rootfs 7,1 « Gio » | facteur ×1,04 appliqué aux Go décimaux puis relus en Gio (confusion d'unités) | +0,2 Gio vs mon 6,89 |
| cryptex 2,8–2,9 Gio | contenu supposé = taille du dmg, **sans la décompression dmg ×1,223** (mesurée sur le 16) | **−0,9 Gio** |
| overhead péri-volume absent | le modèle ne comptait pas les 692 MiB mesurés sur s4 16 | **−0,7 Gio** |
| extras/AppOS absents | — | −0,1 Gio |
| **Total** | | **compat ≈ 9,9–10,0 vs réel modélisé ≈ 11,56 [10,96–12,13]** |

Contre-vérification indépendante : System16 mesuré 8,10 GiB × (dmg 18 / dmg 16 = 1,4499) = **11,74 GiB** —
deux dérivations concordantes. **System18 vanilla ne tient pas dans 10,36 Gio, dans toutes les bornes.**

---

## 3. Livrable 3 — Budget post-install avec marge

### 3.1 Le budget (mesuré)

Conteneur 14,90 GiB (14.md:66 : 3 906 239 × 4 KiB ; j3:4520 « 容量 14.90GiB ») − s1 System iOS 12 4,04 − s2 Data
0,50 − s3 Baseband 0,001 − s5 orpheline ~0 = **10,36 Gio** pour System18 + Data18 + marge (le « 10,35 » de la
mission arrondit la même chose).

### 3.2 Coupes 18 (estimations [H] = ×1,3 central [1,1–1,5] sur le mesuré 16, sauf dit)

| Coupe | 16 mesuré (MiB) | 18 estimé (MiB) | Statut preuve |
|---|---|---|---|
| `.symbols` dyld | (564,6 libérés par le flow) | ~818 [690–925] | mécanisme prouvé [E], taille [H] |
| LinguisticData hors en/fr | 526,4 | 685 [580–790] | [E] 14.md round 94 |
| RequiredByOs 100 % | 337,0 | 440 [370–505] | audit §1.1 [S] ; **coupler aux coupes assistantd/corespeechd/dasd** |
| staged_system_apps 100 % | 304,9 | 550 [335–780] | §1.3 [S] ; incertitude iPad |
| usr/standalone/update | 161,5 | 210 [180–240] | §1.4 [S] |
| Health | 109,3 | 140 [120–165] | §1.6 |
| NanoTimeKit | 32,8 | 42 [36–50] | §1.6 |
| Assistant | 19,7 | 25 [22–30] | §1.6 |
| **Sous-total « cœur »** | **1 491,6** | **2 092 [1 663–2 561]** | |
| PingFang.ttc (CJK) | 74,3 | 95 [80–110] | tofu CJK assumé |
| AppleColorEmoji | 130,4 | 165 [140–190] | tofu emoji — UX YouTube dégradée |
| Liste B (11 frameworks ressources) | 695,0 | 903 [764–1 042] | **audit individuel requis au M3** |
| **Plan maximal** | | **3 255 [2 398–3 561]** | |

### 3.3 Scénarios System18 (vanilla 11 843 MiB central)

| Scénario (vanilla 11 843 MiB central) | Coupes cumulées | System18 | Reste pour Data18+marge |
|---|---|---|---|
| Vanilla (flow .symbols seul) | 818 | **11,56 GiB [10,96–12,13]** | **−1,2 → débordement certain** |
| Cœur seul | 2 092 | 9,52 GiB [8,6–10,7] | 0,84 GiB — le bootstrap seul y tient à peine |
| Cœur + PingFang + emoji | 2 352 | 9,27 GiB | 1,09 GiB — bootstrap + init, plus rien pour les apps |
| **Cœur + PingFang + emoji + liste B (plan max)** | **3 255** | **8,39 GiB [7,4–9,9]** | **1,97 GiB [0,5–3,0]** |
| Plan max sans emoji (UX préservée) | 3 090 | 8,55 GiB | 1,81 GiB |

### 3.4 Besoin Data18 (critère YouTube) et marge

Mesure de référence : Data16-1 à l'install = **623,11 MiB** (j3:4853) = essentiellement le bootstrap procursus
(OpenSSH+Sileo, rootless, /var/jb). Leçon de croissance : Data14 « après usage ~2,1 Gio dont MobileAsset 0,9 »
(14.md:66) — **la croissance Data est pilotée par les daemons qui téléchargent** ; les coupes de daemons du
rapport optimisation §2 (assistantd/dasd/corespeechd…) sont donc une **condition de tenue du budget disque**,
pas seulement RAM.

| Poste Data18 | Central | Intervalle |
|---|---|---|
| Bootstrap rootless complet | 0,61 Gio (mesuré 16) | minimal dropbear-seul ≈ 0,25–0,35 |
| Premier boot + activation (keybags, prefs, logs, caches noyau) | 0,25 | 0,15–0,35 [H] |
| YouTube (critère mission) | 0,45 | 0,30–0,50 |
| YouTube Music | 0,25 | 0,20–0,30 |
| Caches vidéos + WebKit | 0,25 | 0,20–0,50 |
| **Total Data18** | **1,81 Gio** | 1,55–2,15 |

### 3.5 Verdict budget — et la contrainte « ≥ 1 Gio de marge »

**Plan recommandé (install-time, skip au stream — voir 3.6) :**
1. `.symbols` 18 [flow] — 0,80 Gio
2. LinguisticData hors en/fr — 0,67 Gio
3. staged_system_apps 100 % (y compris stub MobileStore ; l'App Store reste) — 0,54 Gio
4. RequiredByOs 100 % (CoreLocationConfig inclus : aucun asset n61) **+ coupes daemons clients** — 0,43 Gio
5. usr/standalone/update — 0,21 Gio
6. Health + NanoTimeKit + Assistant — 0,20 Gio
7. Liste B (MediaAnalysis, TTS Maui, TextRecognition, CVNLP, CameraEffectsKit, AvatarKit, NanoUniverse,
   ARKitCore, CoreHandwriting, NanoTimeKit.framework, CarPlayUIServices) — 0,88 Gio, **après audit individuel M3**
8. PingFang.ttc — 0,09 Gio (tofu CJK assumé)
9. (Plan B si la marge manque : AppleColorEmoji — 0,16 Gio, UX emoji sacrée)

Résultat central : System18 ≈ 8,39–8,55 Gio ; Data18 ≈ 1,81 Gio → **marge centrale ≈ 0,16 Gio avec
l'emoji coupée, 0,00 sans. Avec le bootstrap minimal (dropbear sans Sileo, Data18 ≈ 1,51) : marge ≈ 0,30–0,46 Gio.**

**La marge ≥ 1 Gio demandée est mathématiquement inatteignable avec ce donneur** : il faudrait
System18 ≤ 10,36 − 1,81 − 1,0 = 7,55 Gio, c'est-à-dire ~4,3 Gio de coupes alors que le plan maximal
(avec emoji) n'en livre que 3,25 — il ne reste plus à ce stade que des composants UI-critiques
(SFSymbols 193 MiB = icônes de toute l'UI, CoreUI, AppFonts) ou système (usr/libexec) que je refuse
de recommander sans preuve. Options pour fermer le gap sans mentir : (a) bootstrap minimal (+0,30 Gio
de marge), (b) couper l'emoji (+0,16), (c) une seule app YouTube sans YTM (+0,25), (d) accepter
~0,3–0,5 Gio de marge réelle et piloter la croissance Data par les daemon cuts (la marge « disponible »
est aussi protégée par le fait que System18 est en lecture seule et que la croissance est côté Data,
là où les coupes §2 agissent).

### 3.6 L'ORDRE — et le changement de flow obligatoire

**Le pic transitoire (§2.3) impose de couper AVANT/PENDANT le stream, pas après.** Pour le 16, le flow
pouvait tout écrire puis effacer le .symbols (pic 8,6 < 10,35) ; pour le 18 vanilla le pic est ~12,6 Gio →
**ENOSPC garanti à ~80 % du stream**. Recommandation d'implémentation : remplacer le « `rm -rf` post-stream »
par une **skip-list au déploiement** (`deploy_relative_paths`, `core/ramdisk.py:519`, au lieu de
`deploy_path` intégral, ou élaguage du montage source) : exclusions = items 1–8 ci-dessus. Avec la skip-list,
pic ≈ System18 final ≈ 8,4–8,5 Gio < 10,36 ✓ (0,2 Gio de liberté pendant l'install — tout juste ; surveiller
`fsck_apfs -n` + espace libre avant chaque phase, leçon ENOSPC du j3 sur le Mac vaut pour la NAND).

Ordre temporel recommandé :
- **À l'install (skip-stream)** : items 1–8 (le 16 n'a PAS appliqué ces coupes — l'install j3 est vanilla ;
  il n'y a donc PAS de précédent boot pour 3–7 : première vérification au boot M4, avec retour arrière =
  re-stream de l'item concerné).
- **Au premier boot (bootstrap-init)** : daemon cuts §2 optimisation (indispensables côté Data),
  prefs ReduceMotion/ReduceTransparency.
- **Après validation M4 (post-boot, seulement si l'espace le nécessite)** : emoji, SharingViewService/
  GameCenterWidgets/HDSViewService/DiagnosticsService (43 MiB), Ringtones (17 MiB), OnBoardingBundles,
  AccessibilityBundles — chacun avec sa vérification de feature.
- **Jamais** : SFSymbols, CoreUI, Keycaps/PhoneKeyCaps, Audio//Library/Audio, usr/standalone/firmware,
  usr/libexec, Setup.app, AppStore.app, InCallService/MobilePhone.

---

## 4. Livrable 4 — Verdict risques, classé par (gain/risque)

Note boot = risque pour le démarrage/chemin critique ; note critère = risque pour le critère YouTube.
« Trace » = preuve de dépendance citée en §1. Toute claim du rapport optimisation §3 re-vérifiée.

| Rang | Coupe | Gain 18 (Gio) | Risque boot | Risque critère | Preuve / statut du claim hérité |
|---|---|---|---|---|---|
| 1 | `.symbols` dyld | 0,80 | nul (dyld ne le charge pas) | nul | dsc_deploy.py:17 [E] ; claim « ~590 Mo » ✓ exact — **mais transitoire 18 → skip-stream obligatoire** |
| 2 | LinguisticData hors en/fr | 0,67 | nul | nul (en/fr intacts) | TextInput @0x18fa65f9b ; [E] 14.md:66 ; claim ✓ exact |
| 3 | usr/standalone/update | 0,21 | nul (état « pas d'OTA staged ») | nul | '/usr/standalone/update' 1 hit @0x1d3e8103b ; 'arm64SURamDisk' 0 hit ; baseband réel = firmware/Mav10 ; claim ✓ |
| 4 | staged_system_apps 100 % | 0,54 | faible (énumération vide) | faible (apps système absentes, voulu) | InstalledContentLibrary @0x1b12492ca ; AppStore.app séparé ✓ ; **claim « 290 Mo » corrigé → 305 Mo** ; pas de précédent boot → vérif M4 |
| 5 | RequiredByOs 100 % | 0,43 | nul (mobileassetd à la demande) | nul **si** daemons clients coupés (sinon re-download → pression Data) | state machine §1.1 [S] ; claim « couper les deux ensemble » **confirmé** ; « garder CoreLocationConfig » inutile (aucun asset n61) |
| 6 | Health / NanoTimeKit / Assistant | 0,20 | nul | nul (features mortes voulues) | plugins à la demande ; claims ✓ (Health 109 ✓, NanoTimeKit 33 ✓, Assistant 19,7 ✓) |
| 7 | PingFang.ttc | 0,09 | nul | tofu CJK commentaires — assumé | libGSFontCache @0x1fd138ac6 ; **claim « fonts CJK 210,7 Mo » corrigé : le CJK seul = 74,3 Mo** |
| 8 | Liste B (11 frameworks) | 0,88 | faible attendu | variable par framework (Photos/AR/Memoji/Camera morts) | tailles [S], **audit individuel manquant → M3** |
| 9 | AppleColorEmoji | 0,16 | nul | **élevé UX** (tofu emoji partout) | libGSFont @0x19f1c6b12 path en dur — plan B seulement |
| — | Wallpapers HEIC | ~0,01 | — | — | **non-cible sur 16/18** (procédural, 6,4 MiB) |
| — | « coupe moins risquée qu'une désactivation ? » | | | | Non — cf. RequiredByOs : la **suppression** du catalogue **sans** désactivation des services clients déclenche des re-téléchargements (trace `MA_DOWNLOAD_ASSET`/`com.apple.MobileAssetError.Download`). Le principe du propriétaire est validé : chaque coupe fichier doit être **couplée** à la désactivation du service qui la réclame. |

**Le risque n°1 des coupes** : l'item 4+5 combiné — couper RequiredByOs et les staged apps **sans** couper
dans le même geste `assistantd`/`corespeechd`/`dasd` (côté assets) et `appstored`/`installd` (côté staging,
à vérifier) fait re-télécharger des centaines de Mo sur Data18, exactement le scénario « MobileAsset 0,9 Gio »
qui a tué le 14. Deuxième risque (structurel, pas une coupe) : le flow 16 recopié tel quel **déborde avant
la fin du stream** (pic 12,6 Gio) — la skip-list au déploiement est un prérequis, pas une optimisation.

---

## 5. Ce qui doit être mesuré au M3 (décryptage) pour fermer les incertitudes

1. `du` réel des cibles sur le rootfs J171 et le cryptex 18 → remplace toutes les [H] de §3.2 ;
2. taille réelle du `.symbols` 18 (transitoire d'install) ;
3. contenu réel de `staged_system_apps` iPad (iWork ?) — l'incertitude n°1 des coupes ;
4. nombre de fichiers du rootfs 18 (affine l'overhead 850±150 MiB) ;
5. strings des chemins `PreinstalledAssetsV2`/`LinguisticData`/`staged_system_apps` dans le dyld cache 18
   (mécanisme attendu identique) ;
6. premier boot M4 : logs `mobileassetd`/`appstored`/`installd` juste après les coupes (re-download ? erreurs ?),
   puis `df` System/Data à J+1.

## Sources
- Mesures : `du`/`df`/`plutil`/`stat`/`getxattr` sur `087-86694-044.dmg`, `087-86588-047.dmg`,
  `087-86715-047.dmg` montés RO (8 déc 2026, détachés après usage) ; dyld cache 16 re-signé
  `ipsw/cache/derived/ios16-20H392/dyld4k/` scanné par `mix18/storage/tools/scan_dyld.py` +
  `dyld_context.py` (attribution via `repos/refract/core/dyld_cache.py`).
- Journal : `notes/j3-install.log:4494` (SystemB 13.7 6,96G — **pas** le 16), `:4538` (base_stream),
  `:4590` (2 891 MiB), `:4660-4662` (3 203 MiB + decmpfs stats), `:4851` (s4 **8,10 GiB**), `:4853`
  (Data16 623,11 MiB) ; `notes/j2-install.log:1441` (13.7 = 6,96 GiB).
- Code : `core/decmpfs.py:27` (VERIFIED_TYPES {4,9}), `core/ramdisk.py:489,519` (deploy_path/deploy_relative_paths),
  `patches/n56/ios16/rootfs/base_stream.py` (aplatit cryptex), `impl/rootfs/dsc_deploy.py:17` (rm .symbols),
  `dsc_resign.py` (4K, +15,2 MiB mesurés), `shared/impl/rootfs/baseband_firmware.py:21-22` (Mav10 ≠ update).
- Héritage re-vérifié : `rapports/optimisation-n61-1gb.md` §3 (tailles ✓ exactes sauf staged 290→305 et
  « fonts CJK » en réalité emoji+CJK) ; `mix18/compat/RAPPORT-COMPAT.md` §8 (estimation System18 corrigée
  9,9–10,0 → 11,56 Gio : cryptex sans décompression dmg, overhead absent, unités Go/Gio) ;
  `repos/refract/docs/n56/14.md:66` (précédents [E] : System14 8,09 GiB avec LinguisticData taillé ;
  Data14 2,1 Gio dont MobileAsset 0,9) ; `mix18/m0/RAPPORT-M0.md` §1 (tailles 18).
