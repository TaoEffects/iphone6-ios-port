# Optimisation iOS 16.7.16 pour iPhone 6 (N61, A8, 1 Go / 16 Go)

Mission : rendre le port refract n61 (kernel tvOS 16.6 J42d + userspace D21 16.7.16) réellement utilisable — YouTube + YouTube Music fluides, Wi-Fi, audio, pas de crash au switch d'app. Analyse par lecture de code et binaire uniquement (aucune commande contre un appareil).

**Méthode** : rootfs D21 monté en lecture seule depuis `ipsw/iPhone_5.5_P3_16.7.16_20H392_Restore.ipsw` (entrée zip `087-86694-044.dmg`, 4 723 392 522 o, *Stored* à l'offset zip 1 191 367 071) ; rootfs N61 12.5.8 depuis `ipsw/iPhone_4.7_12.5.8_16H88_Restore.ipsw` (entrée `038-87263-058.dmg`) ; cryptex D21 `087-86588-047.dmg` analysé en flux ; kernel J42d = `ipsw/cache/derived/ios16-20M73/j42d/kernel.raw` (déjà extrait) ; graphe de dépendances établi par scan des 2 708 images du dyld cache D21 avec `core/dyld_cache.py` (attribution string→image). Sur volume monté, `du` sans `-A` = taille physique compressée (ce qui atterrit sur la NAND), `du -A` = logique. Vérifié : `sbin/launchd` 541 600 o logique → 204 KiB physique.

---

## 1. Jetsam pour 1 Go

### Faits mesurés

Le mécanisme du port : base = table D21 de System16, greffe de 9 valeurs prises dans la table iOS 12 de **l'appareil** (`patches/n56/shared/impl/rootfs/jetsam.py:18` `N56_VALUES`, `:31` `compose()`, `:44` `deploy()`). Pour n61, `deploy(..., model="N61")` lit `com.apple.jetsamproperties.N61.plist` de SystemA — j'ai vérifié cette table dans le dmg 12.5.8 n61 : `PListDevice = {WordSize: 64b, ScreenSize: 1334x750, MemoryCapacity: 1024, ProductType: iPhone}` (le garde-fou `compose()` `MemoryCapacity != "1024"` passera), `KernelHighWaterMark = 77` (D21 : 80). Le patch 16 est déjà branché pour n61 : `patches/n56/ios16/rootfs/jetsam.py` appelle `jetsam.apply(rd, mnt, base, model=native_device(ctx).model)`.

Comparaison complète des valeurs par daemon critique (limite = Mo, « act » = `ActiveSoftMemoryLimit`, « inact » = `InactiveSoftMemoryLimit`/`InactiveHardMemoryLimit`) :

| Daemon | D21@16 (base actuelle du port) | N61@12 (natif 1 Go) | Verdict |
| --- | --- | --- | --- |
| SpringBoard | 330 act / 260 inact-soft, InactHard −1, prio 160 | 240 act / 70 inact-**hard**, prio 16 (=160 sur l'échelle ×10) | inact 260 = ~25 % de la RAM tenue par SB pendant qu'une app tourne |
| mediaserverd | −1 act / 75 inact-hard | −1 act / 50 inact-hard | garder 75 (YouTube Music en fond) |
| backboardd | illimité, prio 170 | non plafonné aussi | inchangé |
| WebContent | 1536/1536 → **greffé à 840/840** par le port | 840/840 | réglé par le port ✓ |
| WebKit.Networking | 840/840 | 840/840 | identique ✓ |
| WebKit.GPU (nouveau en 16) | 300/300 | n'existait pas | 300 = 29 % de la RAM |
| CommCenter | 36/20, prio 190 | 36/16, prio 19 | ✓ |
| wifid / apsd / syslogd / powerd / configd | 17/11, 24/24, 12/12, 13/13, 7/−1 | 14/9, 24/24, 12/12, 13/13, 7/−1 | mêmes ordres de grandeur : Apple ne dimensionne PAS ces limites selon la RAM |
| assetsd | 300/20 | 300/17 | ✓ (mais voir coupe §2) |
| SystemApp `com.apple.siri` | inact-soft 250 | — | 250 Mo en idle pour Siri.app, à tuer avec Siri (§2) |
| SystemApp Spotlight / SharingViewService | 300/55, 540/540 | — | seulement sur demande |

**Constat central** : la base D21 est saine pour 1 Go sur tous les petits daemons (Apple garde les mêmes valeurs absolues entre 3 Go et 1 Go). Le seul dimensionnement « 3 Go » qui reste dans la table composée est SpringBoard (330/260) et le process GPU WebKit. L'échelle de priorités 0–210 est gérée par la base (SB 160 = natif 16×10 ✓).

### Proposition de patch

**Fichier** : `patches/n56/shared/impl/rootfs/jetsam.py` — ajouter deux entrées au tuple `N56_VALUES` (le tuple est déjà « les valeurs liées à la mémoire physique », documenté en tête de fichier) :

```python
N56_VALUES = (
    # … (les 9 entrées actuelles, jetsam.py:18-29) …
    # n61 : SB ne doit pas garder 25 % de la RAM quand une app est au premier plan.
    # Natif 12 = 70 inact-hard (trop dur pour SB@16) ; D21 = 260 inact-soft (trop mou pour 1 Go).
    ("Daemon", "Override", "com.apple.SpringBoard", "InactiveSoftMemoryLimit"),   # valeur : 130 (nouvelle, cf. ci-dessous)
    # optionnel si Safari utilisé : ("XPCService", "Override", "com.apple.WebKit.GPU", "ActiveSoftMemoryLimit"),  # 150
)
```

`compose()` copie la valeur depuis la table source (`src[path[-1]]`) — donc pour une valeur *nouvelle* (130 n'existe dans aucune table Apple), le bon mécanisme est un petit `AFTER` dict appliqué après la greffe, ou écrire 130 en dur dans le compose du port n61. **Repli prouvé** : la config n56 actuelle (SB 330/260) boote et fonctionne — si 130 provoque des resprings, revenir à 260 est un simple re-déploiement (le patch est ré-entrant : « 输入是 N56 原表或本函数的输出都得到同一结果 »).

**Ne pas faire** : ne pas plafonner YouTube (catégorie `App`). La table 12 native de CE téléphone n'a aucune limite mémoire pour les apps tierces (`App/Override/Global = {ThreadLimit: 512}` seulement) — c'est le watermark kernel (77 %) qui régule, et un cap inventé (ex. 450) transformerait la pression en kills.

**Risques** : `InactiveSoftMemoryLimit` trop bas → respring en quittant une app gourmande ; mitigation : commencer à 150 puis 130 ; le soft-limit ne tue SB qu'en pression (prio 160 = tué en dernier). Méthode de déploiement inchangée : plist binaire, `chown 0:0`, `chmod 644`, `sync` (`jetsam.py:44-52`).

---

## 2. Daemons : inventaire, classification, coupes

### Faits

- **489** plists de daemons dans le rootfs D21 (`System/Library/LaunchDaemons/`, hors jetsam) ; 48 `RunAtLoad`, 68 `KeepAlive` actifs, 12 `Disabled` d'usine (dont `syslogd`, `cloudkeychainproxy3`, `sntpd`, `facemetricsd`, `iap2d` — la liste exacte dans l'inventaire joint). iOS 12.5.8 natif n61 : **321** daemons — la moitié des daemons D21 n'existait pas sur du 1 Go.
- **`aned` n'existe pas** dans cet userspace : aucun `/usr/libexec/aned`, aucune string `com.apple.ane*` dans les 2 708 images du dyld cache D21. `AppleNeuralEngine.framework` y est (CoreML/ASR le référencent), mais il n'y a **aucun daemon ANE à couper** — sur A8 il ne se passe rien tant qu'aucun app ne demande du ML.
- **`mds_stores` n'existe pas sur iOS** (macOS) — l'équivalent est `searchd` + `corespotlightservice` + `spotlight.IndexAgent` + `spotlightknowledged`.
- **Le cache launchd est la seule source de vérité** : le port injecte le job bootstrap SANS déployer de plist séparée (`patches/n56/ios16/impl/rootfs/launchd_cache.py:51` `compose()` modifie `System/Library/xpc/launchd.plist`, `:67` `sign()` le resigne ad-hoc détaché 4K, `:85` `deploy()`). Preuve au boot n56. Donc une coupe = **retirer l'entrée du cache + `rm` du plist**.
- Graphe de dépendances (scan string→image du dyld cache, 514 noms de services) : **aucun service de la liste de coupe n'est référencé par un binaire du chemin critique** (SpringBoard, backboardd, mediaserverd, wifid, CommCenter, apsd, configd, assertiond, runningboardd, powerd, bluetoothd, locationd, trustd, securityd, akd, fairplayd, keybagd, timed, lockdown, distnoted, cfprefsd, logd, stores). Les seuls clients des services coupés sont des frameworks de features qu'on abandonne expressément (Siri, Photos, Watch…).

### Le mécanisme patchable

Nouveau patch `rootfs.daemon_cuts` (couche rootfs, role overlay) qui :
1. `rd.sh('rm -f System/Library/LaunchDaemons/<label>.plist')` pour chaque coupe — mécanisme déjà prouvé par `dsc_deploy.py:22` (`rm` des `.symbols` ~590 Mo) ;
2. dans `launchd_cache.compose()`, retire les jobs correspondants de `cache["LaunchDaemons"]` (une fonction `cuts=frozenset(...)` passée à compose) — la re-signature et l'écriture existent déjà ;
3. s'exécute **avant** `rootfs.launchd_cache` (dépendance `rootfs.base_stream`).

### Liste de coupe recommandée (familles, avec dépendances mesurées)

**Siri / assistant / vocal** (arrête aussi le téléchargement de la voix neurale ~470 Mo, voir §3) :
`assistantd` (RunAtLoad ; clients mesurés : AssistantServices, VoiceServices, SiriCore, SiriAnalytics, SiriReferenceResolver, IDSFoundation, NetworkServiceProxy — aucun du chemin critique), `assistant_service`, `assistant_cdmd`, `siriactionsd`, `siriinferenced`, `siriknowledged`, `sirittsd`, `voiced`, `speechmodeltrainingd`, `announced` (Annonce AirPods, 1 image cliente), `proactiveeventtrackerd`, `corespeechd` (déclencheur vocal « Hey Siri », KeepAlive, **0 image du cache ne référence son service**), `suggestd` + le trio `CoreSuggestions`/`PersonalizationPortrait` ne perdra que des suggestions.
*Échec des clients* : lookup mach échoue → erreur propre, pas de crash ; le bouton home long ne fait rien (volontaire). `dictée clavier` morte.

**Recherche / Spotlight** : `searchd`, `corespotlightservice`, `spotlight.IndexAgent`, `spotlightknowledged` (clients mesurés : MobileSpotlightIndex, SpotlightFoundation/Services, AppPredictionClient, CoreParsec, PhotosUICore — tous abandonnés). *Effet* : recherche Spotlight vide ; apps CoreSpotlight (aucune ici) loguent une erreur.

**Photos / analyse** : `photoanalysisd` (clients : Photos, PhotoAnalysis, PhotoLibraryServices(+Core), PhotosGraph, GeoServices), `cloudphotod`, `mediastream.mstreamd` (KeepAlive). **`assetsd` : à couper seulement si Photos.app n'est pas utilisé** (PhotoLibraryServices en est le client ; l'app Photos plante/refuse d'ouvrir sa bibliothèque — acceptable pour un appareil YouTube-only, sinon le garder). ⚠ `assetsd.nebulad` est **nebulad = la capture caméra** (`CameraUI.framework/Support/nebulad`, KeepAlive) : **à garder** si on garde la caméra (le port a investi dedans, `impl/rootfs/camera.py`).

**Santé / montre / pairing** : `healthd` (RunAtLoad), `healthappd`, `healthrecordsd`, `sensorkitd` (client mesuré : 1 image — SensorKit, feature santé), `SensorKitALSHelper`, `nanobackupd`, `nanoprefsyncd` (RunAtLoad), `nanoregistryd`, `nanoregistrylaunchd`, `nanotimekitcompaniond`, `wcd` (RunAtLoad), `watchpresenced`, `companion_proxy`, `companionauthd`, `tvremoted`, `nanomapscd`… (c'est exactement l'inverse de la liste que l'autrice déploie pour le health/watch sur 14, `companion/plan.py:26-40` — elle documente donc elle-même que ces labels forment un ensemble cohérent). *Aucun watch ⇒ aucun de ces daemons ne fait quoi que ce soit d'utile.*

**Cloud / iCloud / FindMy** : `cloudd` (clients : CloudDocsUI/CloudDocs — Drive), `cloudpaird` (KeepAlive, watch), `CloudSettingsSyncAgent`, `itunescloudd`, `videosubscriptionsd`, `protectedcloudstorage.protectedcloudkeysyncing`, `icloud.findmydeviced`, `icloud.fmfd`, `icloud.fmflocatord`, `icloud.searchpartyd`, `icloudsubscriptionoptimizerd`, `exchangesyncd` (KeepAlive), `CallHistorySyncHelper`, `inboxupdaterd` (KeepAlive). *La connexion App Store (akd, appleaccountd, amsaccountsd, appstored, itunesstored, storekitd) est conservée intégralement* — mesurée : ce sont des jobs séparés, aucun ne dépend des services coupés.

**Télémétrie / écritures** (voir §4) : `analyticsd`, `aggregated` (KeepAlive), `aggregated.addaily`, `OTACrashCopier` (RunAtLoad), `OTATaskingAgent`, `PerfPowerServicesExtended` (KeepAlive), `IOAccelMemoryInfoCollector`, `systemstats.microstackshot_periodic`, `spindump`, `tailspind`, `sysdiagnose` + `sysdiagnose.darwinos` + `sysdiagnose_helper`, `osanalytics.osanalyticshelper`, `anomalydetectiond`, `securityuploadd`, `diagnosticextensionsd`, `wifianalyticsd`, `swcagent` (drapeau), `spindump`. **`DumpPanic` : garder pendant le bring-up** (copie les panics PMRAM — indispensable pour diagnostiquer le port), couper en prod.

**MDM / entreprise / démo** : `devicemanagementclient.mdmd` (KeepAlive), `remotemanagementd`, `RemoteManagementAgent`, `abm-helper` (KeepAlive), `dmhelper`, `profiled` (KeepAlive), `passcodenagd` (KeepAlive), `ManagedSettingsAgent`, `mobilestoredemod` (KeepAlive, mode démo Apple Store), `ClarityBoard` (KeepAlive, board retail/démo), `checkerboardd`, `dt.AutomationModeUI` (KeepAlive), `dt.remotepairingdeviced`, `askpermissiond` (RunAtLoad, parental), `familynotificationd` (RunAtLoad).

**Maps / AR / CarPlay / loisirs** : `Maps.geocorrectiond`, `Maps.pushdaemon`, `maps.destinationd`, `navd` (KeepAlive), `arkitd`, `carkitd`, `CarPlayApp`, `shazamd`, `sportsd`, `weatherd`, `tipsd`, `translationd`, `watchlistd`, `gamed`, `GameController.gamecontrollerd`, `bookassetd` (Books), `ptpd` (KeepAlive, transfert photo USB), `remoted` (KeepAlive, Remote Desktop), `replayd` (KeepAlive, ReplayKit/enregistrement écran — drapeau si on veut l'enregistrement d'écran), `nearbyd` (KeepAlive), `proximitycontrold`, `homed` (KeepAlive, HomeKit), `liveactivitiesd` (KeepAlive, Live Activities), `sharingd` (KeepAlive, AirDrop/Handoff — clients mesurés : Sharing/SharingUI/CloudKit/WPDaemon/SymptomEvaluator), `identityservicesd` (KeepAlive — clients mesurés : IDS/IDSFoundation/iMessage plugin/FTServices/PDS/CoreFollowUp/WPDaemon ; **aucun n'est App Store**, mais valider la connexion Apple ID une fois sur appareil), `imagent` (KeepAlive, iMessage), `gpsd` (KeepAlive — sur iPhone 6 le GPS vient du baseband via CommCenter ; clients mesurés : 2 images ; couper et vérifier la localisation, ou garder, coût ~2 Mo), `seld` (RunAtLoad, Secure Element — Apple Pay mort, drapeau), `peopled` (RunAtLoad — contacts/identification appelants ; drapeau si on veut le téléphone nominatif), `remindd` (RunAtLoad), `routined` (RunAtLoad, clients : CoreRoutine/libcoreroutine), `sleepd` (RunAtLoad, analyse du sommeil), `safetyalertsd` (RunAtLoad), `terminusd` (KeepAlive), `revisiond` ⚠ **garder** (maintenance FS APFS), `progressd`, `reversetemplated`, `splashboardd` ⚠ **garder** (snapshots de l'app switcher — critère « pas de crash au switch »), `applecamerad` ⚠ garder si caméra gardée, `accessibility.axassetsd` (RunAtLoad — drapeau : tuer si VoiceOver non désiré), `accessoryupdaterd` (RunAtLoad), `mobile.softwareupdated` (RunAtLoad), `softwareupdateservicesd` (KeepAlive par PathState), `SepUpdateTimer`, `MTLAssetUpgraderD`, `driverkitd` (RunAtLoad), `languageassetd`.

**À garder absolument** (chemin critique mesuré + doc `docs/n56/16.md`) : SpringBoard, backboardd, mediaserverd, mediaremoted (contrôle « Lecture en cours »), wifid, CommCenter(+noncellular), apsd, configd, mDNSResponder, powerd, assertiond, runningboardd, thermalmonitord, locationd (le port patche locationd/CoreMotion — `motion.py` ; et note 14.md : boucle wifid↔locationd), bluetoothd/BlueTool, hidd, distnoted, logd, fseventsd, containermanagerd, keybagd, lockdown, securityd, trustd, fairplayd.H2 (DRM App Store), akd/appleaccountd/amsaccountsd (connexion), appstored/itunesstored/storekitd/installcoordinationd/installation_proxy (installation des apps), assetsd.nebulad (caméra), applecamerad (caméra), DumpPanic (bring-up), watchdogd, WirelessRadioManager, timed, chronod (référencé par **UIKitCore** et WidgetKit — mesuré), coresp… `coresessiond`, `runningboardd`, `mtmergeprops` (baseband), `iomfb_*` (affichage), `peakpowermanagerd`, `UserEventAgent`, `ASPCarryLog`, `absd` (NFC), `nfcd`, `aos…` la pile Sécurité/Paiement hors seld.

**Gain RAM au boot** (mesuré sur les listes RunAtLoad/KeepAlive) : ~40 daemons résidents en moins. Chaque daemon résident = 3–15 Mo (limites jetsam 6–60 Mo) + mach ports + threads ; la fourchette honnête est **150–400 Mo de libérés au boot et en idle**, l'équivalent du confort du WebContent qui a déjà causé les crashs de pression sur les portages 1 Go.

---

## 3. Stockage 16 Go : gisements chiffrés

### Budget conteneur (14,9 Gio ; `docs/n56/14.md` : 3 906 239 blocs de 4 KiB)

| Volume | Physique | Source |
| --- | --- | --- |
| SystemA (iOS 12.5.8 natif) | ~4,2 Gio | doc 14.md |
| System16 : contenu rootfs D21 | **4,9 Gio** | `df` du volume dmg monté |
| System16 : dyld cache (cryptex aplati dans `private/preboot/Cryptexes/OS`, `base_stream.py:24-27`), `.symbols` ~590 Mo déjà supprimés par le port (`dsc_deploy.py:4,22`) | **~1,9 Gio** | df du cryptex (2,54 Gio) − 590 Mo |
| **Total System16** | **≈ 6,8 Gio** | |
| Data16 après usage | ~2,1 Gio (dont MobileAsset 0,9 Gio à 14) | doc 14.md |

Reste pour Data16 + croissance : ~3,9 Gio **avant** les coupes ci-dessous, ~5,3 Gio après. Le doc 14.md est explicite : le conteneur plein se traduit par « Setup bloqué, database or disk is full, ENOSPC » et le téléchargement répété de la voix neurale Siri (~470 Mo) est ce qui remplit la partition — d'où la priorité des coupes §2 (Siri + dasd).

### Gisements mesurés (physique, sur le rootfs D21 monté)

| Gisement | Physique | Logique | Coupe proposée | Risque |
| --- | --- | --- | --- | --- |
| `System/Library/LinguisticData` | 616 Mo (630 532 K) | — | garder `RequiredAssets_en.bundle` (64,6 Mo) + `RequiredAssets_fr.bundle` (24,7 Mo), **supprimer le reste ≈ 526 Mo** | clavier/lemmatisation des autres langues cassés ; precedent : «手工裁» déjà fait à la main sur 14 (doc 14.md) |
| `System/Library/PreinstalledAssetsV2/RequiredByOs` | 337 Mo (345 648 K) | — | **tout couper sauf `CoreLocationConfig` (512 K)** ≈ 336 Mo : SharingDeviceAssets 152,9 Mo, ContextKit 76,5 Mo, VoiceResources 38,2 Mo, CustomVoice 37,5 Mo (14 voix, dont « Daniel » fr-FR), VoiceTrigger 13,2 Mo, LanguageDetector 9,1 Mo, GeoPolygon 5,4 Mo, SpeakerRecognition 3,2 Mo | ces assets sont `__RequiredByOS` = Siri/AirPlay/contexte ; la suppression sans couper assistantd provoquerait un re-téléchargement — **couper les deux ensemble** |
| `private/var/staged_system_apps` | 305 Mo (312 560 K) — 31 apps | — | **supprimer toutes les apps sauf `MobileStore.app`** (App Store) ≈ 290 Mo ; elles ne s'installeront pas sur Data16 au premier boot | Apps « désinstallables » (Maps, Books, Tips…) absentes : elles ne s'installent pas, pas de crash ; les stubs `AppPlaceholders` (8,2 Mo) restent |
| `usr/standalone/update` | 161,5 Mo (165 396 K) | — | **supprimer** : c'est le cerveau de mise à jour OTA — aucun OTA possible sur ce port (pas de build D21 pour A8, pas de signature Apple) | aucun : le chemin OTA est mort de toute façon |
| `System/Library/Fonts` : `CoreAddition` + `LanguageSupport` | 136,4 + 74,3 = 210,7 Mo | — | **optionnel, coupé avec précaution** : fonts scripts non-latins (CJK, arabe, indien…) | tofu sur commentaires CJK de YouTube ; à ne faire qu'après validation |
| `System/Library/Health` | 109 Mo | — | couper avec la pile santé (§2) | Health.app mort (voulu) |
| `System/Library/NanoTimeKit/FaceBundles` | 31 Mo | — | couper (cadrans Watch) | aucun (pas de montre) |
| `Applications/` : `SharingViewService.app` 23,7 Mo, `GameCenterWidgets` 7,7 Mo, `HDSViewService` 6,6 Mo, `DiagnosticsService` 5,0 Mo | ~43 Mo | — | optionnel | AirPlay view service mort si coupé |
| `System/Library/Assistant` | 19,7 Mo | — | couper avec Siri | — |

**Total sûr ≈ 1,45 Gio** (sans fonts ni apps optionnels) ; jusqu'à **1,66 Gio** avec les optionnels. System16 passe de ≈ 6,8 à ≈ **5,3 Gio**.

### Méthode de suppression (decmpfs-aware)

1. La suppression est un `rm -rf` par ramdisk SSH (`rd.sh`) — même mécanisme que `dsc_deploy.py:22` (`.symbols`). APFS libère les extents compressés : il n'y a **rien de spécial à faire pour decmpfs** ; decmpfs ne concerne que l'**écriture** (types 4/9 déjà couverts par `core/decmpfs.py:27` `VERIFIED_TYPES`, et le flux 16 repasse par `deploy_path` qui préserve la compression — doc 14.md).
2. Ordre : plus gros d'abord (LinguisticData → PreinstalledAssets → staged apps → UpdateBrain), car c'est l'espace libre **pendant l'install** qui compte (le doc : mesurer l'espace `umount` + `fsck_apfs -n -s` avant d'écrire System16).
3. **Mesurer après `sync` + remontage + fsck**, jamais juste après le `rm` (doc 14.md : « 删完文件立刻量的读数会偏大 »).
4. Intégration refract : un patch `rootfs.prune` (role overlay, `after rootfs.base_stream`, `before rootfs.launchd_cache`) qui enchaîne les `rm` puis un `sync` + vérif de l'espace restant (`fsck_apfs -n` sur le conteneur) avant de continuer.
5. La coupe du téléchargement MobileAsset : c'est `assistantd` (+ `dasd` pour la planification) qui déclenche les ~470 Mo de « voix neurale » — la string `com.apple.MobileAsset.VoiceServices.CombinedVocalizerVoice` est référencée par les images VoiceServices/AssistantServices du cache D21 (mesuré, 5 hits). `mobileassetd` lui-même **reste** (il sert aussi les fonts/geo assets).

---

## 4. Écritures inutiles (usure NAND + latence)

**Faits** (plists D21) : `logd` RunAtLoad+KeepAlive (noyau du logging unifié — **garder**, tout le système écrit dedans) ; `syslogd` **désactivé d'usine** ; `aslmanager` présent (rotation ASL, héritage — coupable) ; `OTACrashCopier` RunAtLoad (copie les crash logs vers l'OTA pour envoi) ; `DumpPanic` RunAtLoad+KeepAlive ; `aggregated` KeepAlive (agrégation perf → `/var/db` sur Data16) ; `PerfPowerServicesExtended` KeepAlive ; `systemstats.microstackshot_periodic` (périodique) ; `IOAccelMemoryInfoCollector` ; `tailspind`/`spindump`/`sysdiagnose`/`osanalyticshelper` à la demande.

**Proposition** : couper la liste télémétrie du §2 (≈20 daemons). Toutes les coupes passent par le même mécanisme cache launchd — le levier « `OverrideProgramArguments` » (réécrire le job dans `launchd_cache.compose()`, ex. `StandardErrorPath: /dev/null`) n'est nécessaire **que pour les daemons qu'on garde** ; pour un YouTube-box, la coupe franche vaut mieux que la redirection.

Flux d'écriture résiduels à assumer (aucun réglage prouvé à proposer) : logd écrit `/var/db/diagnostics` avec rotation automatique ; Data16 grossit par MobileAsset (arrêté avec assistantd/dasd), caches WebKit/app (normaux), et les crash logs (ReportCrash garde — utile pendant le bring-up).

---

## 5. Rendu / graphique (A8)

**Ce que le port règle déjà** (`docs/n56/16.md`) : AGXMetalA8 repassé plateforme iOS, `featureProfile` = tier 1 iOS A8 ; `AGXGLDriver.bundle` transplanté de tvOS (GL/EAGL pour caméra), resign 4K ; `gpu_compat.py` dans le dyld cache.

**Leviers plist prouvés** (chaque clé vérifiée comme **lue par le code** — scan binaire du cryptex D21, 2,74 Go en flux) : `ReduceMotionEnabled` (46 hits), `ReduceTransparencyEnabled` (42), `IncreaseContrastEnabled` (4), domaine `com.apple.Accessibility` (68), `ReduceWhitePointEnabled` (2). Mécanisme : CFPreferences, fichier `/var/mobile/Library/Preferences/com.apple.Accessibility.plist` sur Data16. **Patch** : trois lignes dans le script de premier boot existant (`bootstrap-init.sh` écrit par `impl/rootfs/bootstrap.py`) pour poser `ReduceMotionEnabled=true` et `ReduceTransparencyEnabled=true` — réglage réversible depuis Réglages→Accessibilité. Gain : parallaxe d'icônes/transitions en moins sur le GPU A8 à chaque switch d'app (le switcher déclenche le snapshot + le blur de fond — le blur coûte cher sur A8 ; ReduceTransparency le supprime).

**Non-inventé, donc non proposé** : aucun « downsampling » d'écran par plist n'est documenté/n'a de clé mesurée dans le cache D21. L'écran tourne natif 750×1334. Je m'abstiens (le brief exige du prouvé).

---

## 6. Thermique / autonomie

**Ce que le port règle déjà** (`impl/rootfs/thermal.py` + `thermal_import/`) : import du modèle thermique natif (3 méthodes : `gasGaugeBatteryTemperature`, `updateAllThermalLoad:`, `suppressStandardBehaviors` — `native.py:15`), filtres et politique de veille natifs, usine produit réécrite (`thermal.py` pour 16 : stub `objc_msgSend$sel`).

**Vérifié pour n61** : le binaire `ThermalMonitor` de 12.5.8 n61 a exactement le même sha256 que celui de n56 (`e183e798e323904ad0148db9bf3c7e0d52d77fb7f4b4f6a5f7346db7c4231aea`, mesuré sur les deux dmgs ; c'est `NATIVE_SHA256` de `thermal_import/build.py:28`) — **le garde-fou du port passe tel quel**. Le bundle n61 contient sa classe `tmc29ddb0083b9eadb1a52772aebe779c7` = `tm`+md5(`N61`) (présente dans les strings, mesuré), et `core/native_device.py:26` a l'entrée N61 complète (produit thermique `0x43a35`, comparaison `a94687528900a0721f01096b`, branche `b.ne`) ; `thermal_import/native.py:175` et `embed.py:243` ont déjà le cas N61 (2 mots d'état de filtre au lieu de 3). **Le patch thermal 16 est prêt pour n61 sans modification** — seul point à contrôler au premier boot : le journal de thermalmonitord doit échantillonner (pas de « No sensors found »).

**Recommandé en plus** : rien dans le code (les seuils natifs N61 sont ceux qu'Apple visait pour cette coque/sans coque — les inventer serait de la régression). Les gains d'autonomie viennent des coupes §2/§4 : moins de réveils dasd/analytics = moins de CPU Wi-Fi.

---

## 7. Décodage vidéo : VXD A8

**Mesures** :
- Kernel tvOS 16.6 J42d (`ipsw/cache/derived/ios16-20M73/j42d/kernel.raw`) : **`AppleVXD393` ×1042 strings, `AppleVXD393UserClient` ×87, `AppleVXD393PriorityQueue`, `AppleAVEUserClient`/`AppleAVEDriver`/`AppleAVEH7`** (AVE = l'encodeur). Le décodeur matériel A8 est dans le kernel.
- Dyld cache D21 : le plugin **`/System/Library/VideoDecoders/H264H8.videodecoder`** existe (image du cache, mesuré) et référence `AppleVXD393UserClient` ; `VideoToolbox` et `MediaToolbox` référencent `AppleVXD393` ; il y a aussi `MP4VH8.videodecoder` (MPEG-4), `AV1SW`, `AVD` (A11), `JPEGH1`, `VCH263`, `VCPMP4V`. `VTIsHardwareDecodeSupported` présent (2 hits). **Aucun plugin encodeur H8** (`VideoEncoders` = `H264H9`/`H9`/`JPEGH1`/`VCH263`) — l'encodage A8 passe par l'AVE kernel + glue MediaToolbox (strings AppleAVE dans MediaToolbox/AirPlaySupport, mesuré), cohérent avec « caméra ✅ » sur n56 16.
- Le plugin est sélectionné par SoC (suffixe H8) ; le DT du port est l'arbre natif N61 (t7000) → sélection H264H8.

**Verdict** : **YouTube 360p/480p/720p en H.264 = décodage matériel** sur ce mix (plugin userspace D21 → `AppleVXD393UserClient` → kext tvOS). Le VP9/AV1 (pas de HW sur A8) passe en logiciel (`AV1SW`) — YouTube sert du H.264 aux appareils de classe A8 via la requête de capacité VideoToolbox, c'est le comportement attendu ; l'HEVC n'a aucun plugin H8, ni matériel ni logiciel `.videodecoder` — si YouTube servait de l'HEVC ce serait logiciel via VideoToolbox (lourd) : à surveiller en test, mais ce n'est pas le flux attendu. **Aucun patch à faire** : le câblage existe aux trois niveaux. Preuve à exécuter sur appareil le jour du test (hors périmètre ici) : lecture 720p avec cpuusage de mediaserverd/app bas = VXD actif.

---

## 8. RAM du boot (kernel)

**Ce que le port fait déjà** :
- `impl/kc/strip_tv.py:28-39` retire 8 kexts tvOS inutiles (ANXDPTX, IODisplayPortFamily, STDP2700, TVIR, BluetoothRemote, HSICEthernet, ExternalPowerMonitor, TiSerialFlasherIOCtrl + IOgPTPPlugin optionnel) — moins de pages câblées au boot, s'applique tel quel à n61 (DT n61 sans ces nœuds, mêmes règles de sélection par DT).
- `impl/kc/palera1n.py` : KPF palera1n avec `ssv_required=false` (tvOS 16.6 sans SSV livefs) ; module dyld matché sur 16.7.16.
- `impl/kc/art_wait.py` (SEP ART attend indéfiniment au lieu de paniquer), `impl/kc/apfs_unenc.py` (Data16 non chiffrée), `impl/kc/boot_volumes.py` (vol.fs_spec explicite), `impl/kc/paleinfo_runtime.py` (AMFI 0x1000 pour paleinfo).
- Jetsam : `KernelHighWaterMark` 77 % greffé (§1).

**Recommandations pour n61** : rien à ajouter côté kernel — `ports/n61.py:29-50` (descripteur ios16) a déjà la bonne liste de features (pas de `companion`/`watch`/`ui`/`ssv`, `rootless` par défaut). Les vrais gains mémoire non-paginée arrivent des coupes de daemons (§2) et du jetsam (§1). Ne pas confondre : `kpf-test` (`tools/doctor.py:48`) est l'outil de build du KPF checkra1n, pas un réglage runtime — aucune option à activer. Garder `rootless` (chemin prouvé 16 ; `rootful.py` existe mais l'userspace/jailbreak a été validé rootless, et rootless met le jailbreak sur Data16 ce qui laisse System16 plus léger).

---

## Tableau final priorisé

| # | Action | Impact | Effort | Risque |
| --- | --- | --- | --- | --- |
| 1 | **Coupes de daemons** (~45 : Siri, Spotlight, Photos, Watch/Santé, Cloud/FindMy, MDM, Maps/AR, télémétrie) via `rootfs.daemon_cuts` + re-synthèse du cache launchd | Très haut : 150–400 Mo de RAM au boot/idle ; stop du download Siri 470 Mo ; moins d'écritures | Moyen (1 patch + liste ; mécanismes existants `launchd_cache.py` + `rd.sh rm`) | Faible si la liste est suivie ; valider App Store (install + login) et premier switch d'app |
| 2 | **Suppressions System16** (LinguisticData hors en/fr 526 Mo, RequiredByOs 336 Mo, staged apps hors MobileStore 290 Mo, UpdateBrain 161 Mo, NanoTimeKit 31 Mo, Health 109 Mo) | Très haut : ≈ 1,45 Gio libérés (System16 ≈ 5,3 Gio) ; la marge d'install passe de ~3,9 à ~5,3 Gio | Moyen (1 patch `rootfs.prune` + mesure fsck après sync) | Faible ; fonts CJK (optionnel +210 Mo) à ne couper qu'après validation |
| 3 | **Jetsam n61** : greffe `SpringBoard InactiveSoftMemoryLimit = 130` (+option `WebKit.GPU = 150` si Safari) | Haut : SB relâche ses caches pendant YouTube au lieu de garder 260 Mo | Bas (une entrée + une valeur dans le compose n61) | Moyen — respring possible si 130 trop bas ; repli = valeur D21 prouvée n56 |
| 4 | **Préfs accessibilité au premier boot** (ReduceMotion + ReduceTransparency dans bootstrap-init.sh) | Moyen : GPU soulagé au switch d'app (blur/parallaxe) | Bas (3 lignes) | Quasi nul, réversible dans Réglages |
| 5 | Vérification thermique n61 au premier boot (journal thermalmonitord) | Conformité (rien à écrire — le patch marche tel quel) | Nul | — |
| 6 | Test YouTube H.264 720p (matériel par câblage VXD393 — rien à écrire) | Conformité | Nul | — |
| 7 | Optionnel : couper `DumpPanic`, `replayd`, `seld`, `peopled`, `axassetsd`, fonts CJK | Petit | Bas | Voir §2 — chacun casse une feature nommée |

## Top 3 avant l'install

1. Intégrer `rootfs.daemon_cuts` (liste §2) au port n61 — c'est le plus gros gain RAM/IO pour le critère « pas de crash au switch ».
2. Intégrer `rootfs.prune` (liste §3, ordre : LinguisticData → RequiredByOs → staged apps → UpdateBrain) avec mesure fsck après sync — sans ça, le conteneur 14,9 Gio reste sous tension permanente.
3. Ajouter la greffe jetsam SpringBoard InactiveSoft 130 (§1) — la seule valeur « 3 Go » qui reste dangereuse dans la table composée.

---
*Sources principales* : `patches/n56/shared/impl/rootfs/jetsam.py:15-53` ; `patches/n56/ios16/impl/rootfs/launchd_cache.py:16,51,67,85` ; `patches/n56/ios16/impl/rootfs/dsc_deploy.py:4,22` ; `patches/n56/ios16/rootfs/base_stream.py:24-27` ; `core/decmpfs.py:27` ; `core/native_device.py:23-31` ; `patches/n56/shared/impl/rootfs/thermal_import/build.py:28` / `native.py:15,92,175` / `embed.py:243` ; `patches/n56/ios16/impl/kc/strip_tv.py:28-39` ; `ports/n61.py:29-50` ; `docs/n56/16.md`, `docs/n56/14.md` (section espace) ; plists jetsam `com.apple.jetsamproperties.{D21,N61}.plist` (dmgs `087-86694-044.dmg` / `038-87263-058.dmg`) ; mesures `du`/`df` sur les volumes montés (octobre 2026) ; scans binaires dyld cache D21 (2 708 images) et kernel J42d.
