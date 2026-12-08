# RAPPORT-UIMEM — mix 18 sur iPhone 6 (n61) : (A) l'interface iPad sur 750×1334, (B) la mémoire pour 1 Go

**Date :** 8 décembre 2026 · **Mission :** mix18-UIMEM · **Statut : finalisé**
**Périmètre :** aucun téléphone, aucune commande USB, aucun téléchargement volumineux. Écrits limités à `mix18/uimem/` (ce rapport + `extracts/` : 3 JSON de mesures, ~225 Ko). Dmgs 16 montés en lecture seule pour extraction de plists puis **détachés** (le dmg rootfs 16.7.12 D21 déjà monté par l'agent parallèle dans `mix18/storage/mnt/rootfs` a été lu sans y toucher).

**Méthode :** précédent J2 en priorité (les faits observés > les hypothèses) ; mesures directes sur les dmgs locaux (jetsam N61@12, D21@16, J96@15-iPad-A8, plists SpringBoard iPad 15.8.8 et iPhone 16.7.16) ; code des ports (n61-patcher 13.7, refract 16) relu ; web pour les données publiques (specs, iTunes API live, témoignages iPadOS 18/iPad 7). Tout claim non vérifiable sur le 18 est marqué **« hypothèse M3 »** — sachant que M0 a depuis cassé l'AEA (`mix18/m0/RAPPORT-M0.md` : clés prouvées pour le rootfs 22H390), donc ces hypothèses deviennent des mesures dès l'extraction M3.

---

## PARTIE A — L'interface iPad sur l'écran 4,7" du n61

### A0. Le mécanisme central : l'idiome vient du DeviceTree, pas du rootfs

C'est LE fait qui gouverne toute la partie A, et il est prouvé deux fois :

1. **J2 (13.7, rootfs iPad J96 sur n61)** a booté avec le DT **natif n61** (`targets/n61_ios13.py` : `dt.base` = DT natif repacké ; chaîne validée en J3 contre le vrai DT n61 — `j3-pr24-review.md` §1). Le DT natif porte `compatible = iPhone7,1`, `target-type = N61`, `artwork-device-idiom = phone` (`patches/impl/dt/dt_analyze.py:353`). MobileGestalt lit l'IORegistry → **deviceClass iPhone, user-interface-idiom phone**, quel que soit le rootfs.
2. **SpringBoard est un binaire universel** qui choisit ses fichiers par idiome : le rootfs iPad 15.8.8 (mesuré, `extracts/`) contient `DefaultIconState.plist` = **layout iPhone** (dock 4 : Phone/Safari/SMS/Music) ET `DefaultIconState~ipad.plist` = layout iPad (dock 7 : SMS/Safari/Music/Mail/Calendar/Photos/Notes). Le rootfs D21 16.7.16 (mesuré) contient encore `DefaultIconState-375w-667h~iphone.plist` + `DefaultIconState~iphone.plist` + `DefaultModuleSettings~iphone.plist` — **la nomenclature `~iphone` existe toujours en 16.7.16** (correction au RAPPORT-COMPAT §7 qui la croyait disparue d'après le 15.8.8 — qui est un rootfs *iPad*).

Conséquence : sur le mix 18, SpringBoard (binaire universel du rootfs J171) recevra idiom **phone** (DT natif n61, exactement comme J2) et rendra des layouts compact 375 pt — pas une grille iPad écrasée. **Hypothèse M3 :** que le rootfs J171 contienne bien les variantes phone de ces plists (le 13.7 prouve que ça a existé dans un rootfs iPad ; le 16.7.16 iPhone le prouve dans la génération précédente ; les Assets.car 18 restent à inspecter).

### A1. Que fait SpringBoard iPad 18.7.12 sur l'écran n61 — élément par élément

**Ce que J2 a montré concrètement** (runbook J2-runbook.md « ★ RUN 14 », README n61-patcher, docs/N61.md) : écran pomme → barre → assistant de config iOS 13 (« Démarrage rapide », fond iOS 13 de l'assistant) ; **activation Apple passée ; App Store opérationnel (achats + téléchargements cloud constatés)** ; Wi-Fi, écran, tactile, audio (sonneries via Tunings N61) OK ; icône Cydia présente ; fond d'écran **noir** (wallpapers volontairement absents, `install_wallpapers: False` — le catalogue HEIC adaptatif avait **gelé le téléphone**). Seule vraie perte J2 : Touch ID (SEP).

Par élément, avec idiom=phone attendu (DT) :

| Élément | iPad natif (J171, 10,2" 1080×810 pt) | Attendu sur n61 avec idiom phone | Preuve / statut |
|---|---|---|---|
| Grille home | 5 col × 6 rangs portrait (6×5 paysage), dock 6 apps + apps récentes, placement libre iOS 18 | 4 col × 6 rangs, dock 4 (mesuré `DefaultIconState-375w-667h~iphone.plist` D21 : 18 rangs page 0 dont 2 widgets, dock 4) | J2 = apparence iPhone observée ; plist 375w-667h existe en 16 — hypothèse M3 qu'elle existe en 18 |
| Dock | 7 items par défaut (mesuré 15.8.8 iPad) | 4 items | J2 ✓ |
| Multitâche | Split View/Slide Over (pas de Stage Manager : A10 exclu — seulement A12X+/M1, public) | App switcher cartes iPhone ; pas de split view du tout — **un bonus sur 1 Go** | iOS facts publics ; J2 ✓ |
| Status bar | iPad : heure centrée, minimale | iPhone : heure gauche / batterie droite | J2 ✓ (assistant affiché normalement) |
| Control Center | Colonne latérale iPad | Carte iPhone (`DefaultModuleSettings~iphone.plist` existant en 16.7.16 D21, mesuré) | hypothèse M3 pour le ~iphone 18 |
| Clavier | Layouts iPad (375 pt = touche minuscule si idiom pad) | `KBLayouts_iPhone.dat` — c'est exactement ce que J2 overlaid depuis N71 (13.7) | pour 18 : overlay donor D22 16.7.16 si besoin (M5 cosmétique) |
| Rotation | Home screen pivotable iPad | n61 : SB portrait-only comme un iPhone non-Plus | J2 : rien de signalé |
| Boot logo | `applelogo@2x~ipad` | `applelogo@2x~iphone` lu via artwork-device-idiom du DT | J2 ✓ (écran pomme affiché) ; j3-review §2 « logo @2x~iphone ✓ » |

**Ce qui casse vraiment si l'idiome pad fuyait** (scénario de repli à tester au premier boot, pas l'attendu) : grille 5-col déborderait/comprimerait les icônes à 375 pt, dock 6-7 + section « apps récentes » inviable, contrôles de Split View en geste brisé, clavier iPad gigantesque mais fonctionnel — moche mais *bootable et utilisable* (Auto Layout). Le critère YouTube resterait atteignable : les apps tierces portent leurs propres assets.

### A2. Apps iPhone-only vs universelles — le cas YouTube/YTM

**Mesuré iTunes API le 8 déc 2026** (`extracts/jetsam-J96-15-subset.json`) :

| App | version | minOS | `features` | taille IPA |
|---|---|---|---|---|
| YouTube (id 544007664) | 21.49.5 | **17.0** | **`iosUniversal`** | 407,6 Mo |
| YouTube Music (id 1017492454) | 9.49 | **17.0** | **`iosUniversal`** | 305,6 Mo |

**Les deux sont universelles iPhone+iPad** (supportedDevices liste iPhone6 et ~170 refs iPad). Le mécanisme de résolution App Store (critere-youtube §7, vérifié) : l'installation se décide sur (a) la version déclarée (SystemVersion 18.7.12 ≥ 17.0 ✓) et (b) la classe d'appareil vue par le store — **deviceClass lu de MobileGestalt → DT n61ap → « iPhone »**. Donc :

- **YouTube/YTM sur ce mix : l'App Store voit un iPhone** → il sert l'app, et UIKit rend la **slice iPhone** (idiom phone, 375 pt natifs). **Pas de letterboxing, pas de mise à l'échelle** — c'est le cas nominal. C'est ce que J2 a observé (« apps lancées en apparence compacte », App Store opérationnel).
- Le cas « app iPhone-only sur identité iPad » ne s'applique **pas** à YT/YTM. Pour mémoire : une app iPhone-only installée sur une identité iPad se lance en **mode compatible 1x/2x** (fenêtre centrée ou pixel-doublée — comportement documenté Apple/depuis toujours). Si un jour l'identité fuyait vers « iPad », YT universelle basculerait sa storyboard iPad sur 375 pt = layout iPad en compact = **letterboxing/marges** — moche mais fonctionnel ; l'app resterait *utilisable*.

### A3. Réglages Gestalt/UIDevice pour 18

- **J2 n'a utilisé AUCUN overlay Gestalt** — relire `repos/n61-patcher/patches/` : aucun patch MobileGestalt. L'identité (user-interface-idiom=phone, deviceClass=iPhone, UIDeviceFamily) découle du **DT natif** ; le rootfs J96 y ajoute les ressources iPhone par overlay de fichiers (ui_resources/phone_ui_apps/settings_icons, profile **n71 = iPhone 6s @2x 4,7"**). Ne pas réinventer ce qui marche.
- **16 (refract)** a un overlay Gestalt d'un seul type : `avgestalt.py` — la table `_devices` d'AVGestalt dans le dyld cache (pour les **features caméra**, pas l'UI idiom). Pour 18 : même patch, et **plus simple** — le donor étant J171, la table contient nativement l'entrée J171 (frankenios §6.2) : renommer en N61 + rabaisser ~16 clés A10→A8 (caméra).
- **Ce qu'il faut re-dériver pour 18 (les 5 sites UIK de mobileactivationd)** : `patches/n56/ios16/impl/rootfs/activation.py` réécrit 5 sites d'appel (`UIK_CALLS = 0x100042F80, 0x1000070AC, 0x100021124, 0x100021164, 0x10002C948`), redirige `aks_system_key_operation` (0x1000908bc) vers un stub `SecKeyCopySystemKey`, injecte `n56-mobileactivation.dylib` servant des clés SEA de référence ; garde-fou `SOURCE_SHA256` verrouillé sur le binaire 20H392. Pour 18.7.12 : mêmes outils sur le binaire 22H390 (déverrouillable depuis M0), nouvelles adresses, sha à ré-extraire ; risque identifié : types de clés supplémentaires dans le flux 18 — se voit au premier boot en série (compat §6). **Rien d'autre à toucher à l'activation : le précédent J2 (rootfs iPad + DT iPhone) est PASSÉ, et le 16 (DT iPhone + SEP 12 + patch UIK) aussi.**
- **Ne pas « forcer l'idiom iPhone pour les apps »** : il n'y a rien à forcer — l'idiom est déjà phone via le DT, et le forcer par overlays (plist Gestalt injectée/dylib) serait du code nouveau à risque nul-bénéfice. Correctif inutile.

### A4. ASSETS : cohérence d'échelle

- **iPad 7 = @2x** (2160×1620 @264 ppi → 1080×810 pt) ; **n61 = @2x** (750×1334 → 375×667 pt). Même échelle d'assets : **aucune re-rendition à fabriquer** — les renditions @2x des catalogues universels servent les deux. Les @3x du D21 (Plus) ne serviraient que si un overlay D22 n'était pas disponible.
- **Ce que J2 observait réellement** : icônes iPhone @2x (masques MobileIcons @2x choisis par `ui_resource_items` quand profile n71), Settings N66, boot ProgressUI iPhone, fond noir. Le letterboxing **n'est pas apparu** : l'idiom phone rend les layouts iPhone natifs à 375 pt.
- **18** : les ressources se déplacent dans les Assets.car (déjà vrai en 15/16) ; l'injection cross-génération (16 → SB 18) doit se valider **fichier par fichier** contre le donor 18 (compat §7.2) — c'est le seul vrai boulot UI, et il est cosmétique.

### A5. VERDICT A

**L'UI iPad sur 750×1334 est VIVABLE pour le critère YouTube/YTM.** Le précédent J2 (rootfs iPad, DT iPhone, App Store OK, activation OK, UI compacte observée) est exactement le mix 18 une génération plus tard ; YouTube/YTM sont universelles (mesuré) donc elles rendront la slice iPhone à 375 pt sans letterboxing. Le risque résiduel (le rootfs 18 ne contiendrait pas les variantes phone des plists SB) est détectable au premier boot M4 et réparable par overlay.

**Les 3 correctifs max pour M3/M4/M5, classés impact/risque :**

1. **[impact décisif / risque nul] Ne rien faire UI au premier boot (vanilla) et vérifier l'idiom en série à M4** : est-ce que SpringBoard rend le layout phone (grille 4 col, dock 4) ou pad ? Un seul critère de décision, zéro code nouveau, conforme à la règle « vanilla d'abord ». Si phone → l'UI est déjà bonne pour le critère, arrêt là.
2. **[impact moyen / risque moyen] Si idiom pad OU cosmétique souhaitée : overlay @2x téléphone depuis D22 16.7.16** (`iPhone_4.7_P3` 4,7" @2x, dernier rootfs téléphone arm64 — mécanisme ui_resources/phone_ui_apps éprouvé J2, plist cible `DefaultIconState-375w-667h~iphone.plist` encore nommée ainsi en 16.7.16, mesuré). Coût : ~5-6 Go à télécharger → **seulement quand le disque le permet**, validation fichier par fichier contre le SB 18. À ne PAS faire avant le boot (risque de bloquer M4 pour de la cosmétique).
3. **[impact = éviter le brick / risque nul] Interdits** : wallpapers HEIC adaptatifs (gel documenté du 13.7 — fond noir assumé, comme J2 ET J3 : « fond d'écran noir = attendu », j3-install.log:5018), et tout overlay Gestalt d'idiom tant que le DT le fait nativement.

---

## PARTIE B — Configuration mémoire pour 1 Go

### B0. Le fait structurant : pas de swap, jamais

**L'iPhone 6 n'a jamais eu de swap disque** : iOS sur A8 = **compression mémoire in-kernel (le « memory compressor ») + jetsam, et rien d'autre** ; le swap disque n'existe chez Apple que sur les iPad M-series avec Stage Manager (public : mécanique connue, et les bootargs J2/J3 n'ont aucun `swap=` : `rd=disk0s1s4 -v amfi_get_out_of_my_way=1 cs_enforcement_disable=1 wdt=-1 debug=0x2014e`). Conséquence : **le jetsam EST la politique mémoire** — le retune n'est pas une optimisation optionnelle, c'est la seule administration de la RAM. Le watermark kernel (`KernelHighWaterMark`, % de RAM au-delà duquel le kernel presse jetsam) est le robinet maître : **77 %** sur ce téléphone (mesuré N61@12).

### B1. La baseline 16 → ce qu'elle devient en 18.7.12

**Mesuré 16 (rapport optimisation-n61-1gb + mes vérifications du jour)** :
- 321 plists daemons en 12.5.8 natif n61 (mesuré) ; **491** dans le rootfs D21 16.7.16 (mesuré ; 489 hors jetsam) ; l'audit 16 : ~45 coupables à couper pour 150–400 Mo gagnés au boot/idle, graphe de dépendances string→image (2 708 images du dyld cache D21, 514 services) = la méthode, aucun service coupé référencé par le chemin critique.
- `aned` **n'existe pas** dans le rootfs 16 D21 (mesuré, aucune string `com.apple.ane*` dans le cache) → rien à couper en 16.

**Pour 18 (estimations, à mesurer au M3)** :
- Plists daemons attendues **550–650** (compat §8 : contenu +45 %). **Hypothèse M3** — se compte au premier listing du rootfs déchiffré.
- **`aned`/ANE en 18 : quasi-sûr absent-inoffensif.** L'iPad 7 (A10) est « le dernier iPad supporté **sans Neural Engine** » (Wikipedia, specs Apple) ; l'IPSW `iPad_10.2` couvre aussi iPad 8 (A12) / iPad 9 (A13) qui ont une ANE → **le rootfs peut embarquer aned** (hypothèse M3), mais sur n61 il n'y a **aucun nœud ANE dans le DT natif** → le daemon ne trouve rien et reste inactif (comportement iPad 7 lui-même). Candidat coupe comme les autres, pas un risque.
- **Témoignage public utile** : iPadOS 18 sur iPad 7 (A10, 3 Go) est rapporté « barely usable » par les utilisateurs (Reddit r/ipad, sept 2024+) — c'est **CPU-borné**. Sur 1 Go, la même UI + décodage **logiciel** (frankenios §5 : pas de chemin VXD dans l'userspace iPad 18) → les coupes de daemons et le retune jetsam ne sont pas du confort, ce sont les conditions du critère.

### B2. Jetsam 18 : mécanisme de greffe J171 → n61

**Le mécanisme 16, relu dans le code** (`patches/n56/shared/impl/rootfs/jetsam.py`) :
`deploy(rd, mnt, base, model)` lit la table du **modèle natif** copiée dans le rootfs (`com.apple.jetsamproperties.N61.plist` posée par l'étape model-files depuis SystemA), la **compose** sur la **table donor** (base) — greffe de 9 valeurs « mémoire physique » (`N56_VALUES` : PListDevice, KernelHighWaterMark, WebContent act/inact ×4, SystemApp SMS/phone/mail) — et écrit la table composée. La doc du code dit pourquoi on ne peut PAS juste coller la table 12 : sa whitelist XPC (`ExecuteAllowed=false`, figée 12) ferait silencieusement refuser des XPC services 13–18 (le réflexe « table 12 entière » de J2 a marché sur 13.7 mais est un piège connu depuis). **Pour 18 : base = `com.apple.jetsamproperties.J171.plist`** (donor native du rootfs 18.7.12 — l'équivalent exact du `D21` lu dans `impl/rootfs/jetsam.py:8` ; hypothèse M3 sur son existence/son nom, structure `Version4` stable de 12→16 mesurée sur 4 tables locales).

**Valeurs mesurées ce jour** (extraits complets dans `extracts/*.json`) :

| Clé | N61@12 (1 Go, natif) | J96@15 (iPad A8, 2 Go) | D21@16 (3 Go) | J171@18 attendu (hyp.) | Greffe n61-18 |
|---|---|---|---|---|---|
| `KernelHighWaterMark` | **77** | 86 | 80 | 80–90 | **77** (du natif, prouvé J2/J3) |
| `UserReclaimableLimit` | 55 | 55 | 55 | 55 | base (55 partout) |
| SpringBoard act/inact | 240 / **70 hard** | 315 / 240 soft | 330 / **260 soft** | ≥330 / ≥260 | inact-soft **150 puis 130** (nouvelle, pas Apple) |
| mediaserverd inact-hard | 50 | 75 | 75 | 75 | base (75 = YTM fond OK) |
| WebContent act/inact | 840/840 | −1/−1 | 1536/1536 | ≥1536 | **840/840** (greffées — cap pensé pour 1 Go) |
| WebKit.GPU | — (n'existe pas en 12) | 200 | 300 | ~300 | **150** (option, si Safari) |
| App/Global | ThreadLimit 512, **aucune limite mémoire** | idem | idem + LogicalWritesLimit | idem | **ne pas plafonner** (leçon 12 : un cap inventé transformerait la pression en kills) |
| `JetsamPriority` SB | 16 (éch. 0–21) | 16 (×10 en 16 : 160) | 160 | 160 | base (échelle 0–210 gérée par la base) |

L'échelle de priorités et les ~530 overrides de la base J171 (structure D21 mesurée : 530 daemons, 64 XPC, 5 SystemApp) restent ceux d'Apple pour 18 — on ne touche QUE ce qui est dimensionné « 3 Go ».

### B3. Plan mémoire M3 par phases

**(i) Install-time — le strict nécessaire pour ne pas mourir au premier boot.** Une seule écriture mémoire : le compose jetsam ci-dessus **avant le premier boot** (risque top-5 de compat §10 : « table J171 3 Go non retunée + UI sur 1 Go → respring SB en boucle sous watchdog »). Ordre exact :
1. model-files copie `com.apple.jetsamproperties.N61.plist` de SystemA (12.5.8) → System18 (mécanisme prouvé J2, jamais purgé — le purge de `/Library` du boot stock ne touche pas `/System/Library/LaunchDaemons`) ;
2. `deploy(rd, mnt, base=J171, model="N61")` — greffe des 9 valeurs ;
3. **`AFTER`-dict n61** (mécanisme proposé par le rapport optimisation, les valeurs 130/150 n'existent dans aucune table Apple) : `Daemon/Override/com.apple.SpringBoard/InactiveSoftMemoryLimit = 150` (première marche ; 130 à la validation), `XPCService/Override/com.apple.WebKit.GPU/ActiveSoftMemoryLimit = 150` (option Safari) ;
4. plist binaire, `chown 0:0`, `chmod 644`, `sync` (le déploiement du code) ; ré-entier (prouvé).
   Bootargs de premier boot : garder `wdt=-1` (pas de watchdog pendant l'orage du premier boot — précédent J2/J3), l'enlever en prod. **Aucun réglage swap n'existe à faire** (B0).
   *(Les coupes disque de compat §8 — .symbols, LinguisticData… — sont install-time aussi, mais pour l'ESPACE : s'y référer, hors périmètre de ce rapport.)*

**(ii) Post-boot — les retunes de confort, après validation du boot vanilla :**
1. **Coupes de daemons ~45** (rapport optimisation §2 : Siri/Spotlight/Photos/Watch-Santé/Cloud-FindMy/MDM/Maps/télémétrie) — mécanisme `rm plist` + re-synthèse du cache launchd (`launchd_cache.py` compose/sign/deploy prouvé en 16) ; **les labels se re-confirment sur les plists 18 au M3** (la liste 16 est le modèle, le graphe string→image se refait sur le dyld cache 18 — méthode identique, hypothèse M3 sur les labels nouveaux : 550–650 plists attendues). Gain : 150–400 Mo résidents + stop du téléchargement des voix Siri (~470 Mo de NAND).
2. **Prefs accessibilité au bootstrap** : `ReduceMotionEnabled=true` + `ReduceTransparencyEnabled=true` (3 lignes dans bootstrap-init.sh ; le blur du switcher coûte cher sur A8 — rapports §5). Réversible dans Réglages.
3. Garder (chemin critique mesuré + J2/J3) : wifid/CommCenter/apsd/powerd/assertiond/runningboardd/mediaserverd/backboardd, la pile App Store (akd→installcoordinationd), **DumpPanic en bring-up**, **splashboardd** (snapshots du switcher — critère « pas de crash au switch »), revisiond (APFS), assetsd.nebulad + applecamerad (caméra).

**(iii) Le critère YouTube sur 1 Go — budget et risque réel :**
- **Le cadre mesuré** : pas de limite App dans la table native de CE téléphone (mesuré : `App/Global = {ThreadLimit 512}` seulement) → YouTube grandit jusqu'au watermark 77 % ≈ **~790 Mo de budget système partagé**, là où jetsam commence à tuer en priorité croissante (SB prio 160 = parmi les derniers ; les caches SB relâchés par l'inact-soft 130 aident justement là).
- **Ordres de grandeur (dérivations honnêtes, pas des mesures)** : idle System18 retuné ≈ idle-16 +150–300 Mo − coupes 150–400 Mo ≈ **350–500 Mo** ; l'app YouTube 18.7 (IPA 408 Mo installée, UI 18 plus lourde, **décodage logiciel H264**) en lecture : **300–500 Mo** en processus — la fourchette croise le budget : **480p = marge correcte ; 720p = zone grise (CPU A8 sw-decode + RAM) ; 1080p = à ne pas tenter.** Signatures attendues d'un kill : app relancée à froid au switch, « l'app s'est fermée » en lecture — pas de crash système (jetsam isole l'app).
- **Mitigations, dans l'ordre** : (1) le retune install-time ci-dessus (SB 150→130, WebKit.GPU 150, watermark 77) ; (2) les coupes (ii.1) ; (3) **qualité fixée ≤480p dans l'app** (réglage manuel YouTube ; l'auto-bitrate peut servir du 720p sur identité iPad) — 360p = filet ; (4) **ne pas plafonner l'app par jetsam** (leçon 12) ; (5) YTM en audio = ~léger (mediaserverd capé 75 en fond par la base, comme D21) ; (6) **Safari/m.youtube.com n'est PAS la mitigation** : WebContent 18 est plus lourd que l'app native et le cap greffé 840/840 le tuera plus tôt — c'est le filet de secours si l'app elle-même est instable, pas le chemin recommandé.

### B4. VERDICT B — la config mémoire M3 en une page

**Plists exactes, valeurs, ordre d'application** (tout dans System18 = `/System/Library/LaunchDaemons/` du rootfs J171 déchiffré, écrit par le ramdisk SSH au moment du model-files, AVANT premier boot) :

| # | Action | Fichier / clé | Valeur | Source |
|---|---|---|---|---|
| 1 | Copie du natif | `com.apple.jetsamproperties.N61.plist` (SystemA 12.5.8 → System18) | — | mécanisme J2 (native_model_files) |
| 2 | Compose | base = `com.apple.jetsamproperties.J171.plist` (donor 18.7.12, lu sur place) + greffe N61 : `PListDevice` (MemoryCapacity 1024/1334×750/iPhone), `System/Override/Global/KernelHighWaterMark` **77**, `XPCService/Override/com.apple.WebKit.WebContent{,.Development}/{Active,Inactive}SoftMemoryLimit` **840**, SystemApp SMS/phone/mail | écrit dans `com.apple.jetsamproperties.N61.plist` | `jetsam.py` 16, N56_VALUES ; valeurs mesurées N61@12 |
| 3 | AFTER n61 | `Daemon/Override/com.apple.SpringBoard/InactiveSoftMemoryLimit` | **150** (→ 130 à la validation) | rapport optimisation §1 (260 D21 = 25 % RAM) |
| 4 | AFTER n61 (option) | `XPCService/Override/com.apple.WebKit.GPU/ActiveSoftMemoryLimit` | **150** | rapport optimisation §1 (300 D21 = 29 % RAM) |
| 5 | Format | plist **binaire**, `chown 0:0`, `chmod 644`, `sync` | — | `jetsam.py:44-52` |
| 6 | Bootargs M4 | `wdt=-1` au premier boot (retirer ensuite) | — | J2/J3 |
| 7 | Post-boot | daemon cuts ~45 (labels re-confirmés sur plists 18) via rm + re-synthèse cache launchd | — | optimisation §2, méthode 16 |
| 8 | Post-boot | `com.apple.Accessibility` : ReduceMotion + ReduceTransparency dans bootstrap-init.sh | true | optimisation §5 |
| 9 | Interdits | aucune limite mémoire App ; pas de table 12 entière ; pas de swap (n'existe pas) | — | leçon 12 + B0 |

**Risque YouTube-1 Go en une phrase :** réel mais maîtrisé — 480p attendu franc, 720p en zone grise (décodage logiciel + UI 18), la config ci-dessus (watermark 77 + SB 130 + coupes) est ce qui fait tenir le critère, et un kill éventuel ne coûte qu'un relancement de l'app.

---

## Sources
- **J2 (le précédent)** : `notes/J2-runbook.md` (RUN 14 + post-boot), `repos/n61-patcher/{README.md,docs/N61.md,targets/n61_ios13.py,patches/rootfs/{ui_resources,phone_ui_apps,settings_icons,adaptive_wallpapers,n56_model_files}.py,patches/impl/rootfs/phone_ui.py,patches/impl/dt/dt_analyze.py}` ; `notes/j2-install.log`.
- **16** : `repos/refract/patches/n56/{shared/impl/rootfs/jetsam.py,ios16/impl/rootfs/{jetsam,activation,avgestalt}.py,ios16/rootfs/{jetsam,activation}.py}` ; `rapports/optimisation-n61-1gb.md` (Q1/Q2) ; `notes/j3-install.log:5018` ; `rapports/j3-pr24-review.md`.
- **18** : `rapports/frankenios-18-analyse.md` §5-§7, §10.1 ; `mix18/compat/RAPPORT-COMPAT.md` §6-§8, §10-§11 ; `mix18/m0/RAPPORT-M0.md` (AEA cassé) ; `mix18/RAPPORT-M1.md` ; `rapports/critere-youtube-et-versions.md` §1, §7.
- **Mesures du jour** (dmgs locaux RO, détachés après) : jetsam N61@12 (`038-87263-058.dmg`, re-montable), J96/J81@15 iPad (rootfs `098-68727-067.dmg`, monté juste avant sa suppression du cache le 8 déc — **les extraits `extracts/jetsam-J96-15-subset.json` sont la seule trace restante de cette table A8-2-Go**), D21@16 + SpringBoard 16.7.16 plists (dans `mix18/storage/mnt/rootfs`, montage de l'agent M0/storage) — extraits : `mix18/uimem/extracts/{jetsam-N61-12,jetsam-D21-16}.json`, `jetsam-J96-15-subset.json`. Le dmg tvOS 096 a aussi été supprimé du cache (aucune mesure de ce rapport n'en dépendait). Le dmg D21 `087-86694-044` reste dispo pour re-vérification.
- **Web (8 déc 2026)** : iTunes lookup API (YouTube 21.49.5 / YTM 9.49 : minOS 17.0, `iosUniversal`, iPhone6 listé) ; Wikipedia iPad 7 (A10, 3 Go, dernier iPad sans Neural Engine) ; Apple specs iPad 7 (2160×1620 @264 ppi) ; EveryMac Apple TV HD (A8, 2 Go) ; MacStories iPadOS 18 review (grille libre) ; grilles iPad 5×6/6×5 (veroniiiica) ; MacObserver (mode compatible iPhone-only 1x/2x) ; r/ipad sept 2024 (« iPadOS 18 barely usable » sur iPad 7).

## Annexe — statut d'hygiène
Aucun dmg de mon fait reste monté (096-tvOS et 038-12.5.8 détachés ; les montages restants — 087-86694, 087-86588, 098 — appartiennent à l'agent M0/storage ou pré-existaient). Aucun processus persistant, aucune boucle, aucun téléchargement volumineux (réseau du jour : réponses API/WEB ~très petites). Écrits : `mix18/uimem/` uniquement.
