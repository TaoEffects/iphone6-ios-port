# VERDICT — iOS 17 sur iPhone 6 (n61, A8/T7000)

**Date :** 2026-12-07 · **Auteur :** session Mistral Vibe (mission tao) · **Statut : finalisé** (toutes les sessions de recherche rendues, preuves PAC instruction-level incluses : §4.1 + rapports/preuves-pac-ios17.md)

---

## 0. TL;DR — le verdict, cash

1. **« iOS 17 littéral » (les binaires qu'Apple publie pour iPhone XS+) : MUR RÉEL, prouvé au niveau instruction.** Toute la ligne iOS 17+ pour téléphones A12+ est compilée **arm64e avec instructions PAC**, hardware inexistant sur A8 (ARMv8.0). Mesuré : le shared cache iOS 17.7 (XR, A12) = **58 fichiers, tous `dyld_shared_cache_arm64e`, zéro slice arm64** ; **25 923 520 instructions PAC** dans 3413 dylibs (3,94 % du code, 1 PAC / 25 instructions) ; le kernel iOS 17 lui-même = arm64e, **561 245 PAC** (kernelcache + kexts, 6,44 %). Contraste décisif : le donor iOS 16.7.16 iPhone 8 Plus (celui de refract) = cache 44/44 arm64, **0 PAC sur 7,7 M d'instructions kernel** — le mur commence exactement à iOS 17. Détails : §4.1 + rapports/preuves-pac-ios17.md.
2. **« iOS 17-class » / « iOS 18-class » sur l'iPhone 6 : AUCUN MUR DUR CONNU.** Et ce n'est pas un pari à la vibes — c'est documenté par un projet qui le fait DÉJÀ à une version de moins :
   - **Refract** (CelestialSayuki, ex-n56-patcher) fait tourner **iOS 13.7 → 16.7.16 sur iPhone 6 Plus** — même SoC A8, même 1 Go de RAM — avec GPU, Wi-Fi, Bluetooth, baseband, audio, caméra, NFC, activation, iCloud, App Store et jailbreak palera1n. Sources : repos clonés, docs lues intégralement, issues réelles d'utilisateurs.
   - La recette : **kernel tvOS d'un autre appareil A8 (Apple TV HD J42d) + userspace arm64 d'un appareil A11/A10 + shims**. Apple elle-même fournit les deux moitiés, signées.
   - **Le kernel A8 le plus récent qui existe : tvOS 26.6.1 (23L781, 26 oct 2026, signé)** = Darwin 25.6 — Apple compile ENCORE des kernels pour l'A8 aujourd'hui.
   - **Le userspace arm64 sans PAC le plus récent : iPadOS 18.7.12 (22H390, 9 nov 2026, signé)** pour iPad 7 (A10).
3. **Le critère réel (YouTube + YouTube Music) exige iOS/iPadOS ≥ 17.0 depuis août/oct 2026** (vérifié App Store/API iTunes le 2026-12-07). Donc :
   - iOS 16.7.16 sur n61 = **jalon d'ingénierie**, pas la ligne d'arrivée (YouTube n'y installerait que la « dernière version compatible » mi-2026).
   - **Cible recommandée : « iOS 18-class » = kernel tvOS 18.2.1 J42d (Darwin 24) + userspace iPadOS 18.7.12 iPad 7 (Darwin 24.7)** — même génération, mix propre du style de ceux que refract pratique. Upgrade kernel → tvOS 26.6.1 ensuite si le couple tient.
   - tvOS 26 complet (userspace Apple TV, arm64 lui aussi) = fallback exotique (UI télécommande, pas d'app YTM).
4. **Le chemin jusqu'au critère :** go/no-go checkm8 (prêt, tel en charge) → ramdisk SSH (RAM-only) → install iOS 13.7 n61 (prouvée par tlfares, premier feu vert flash) → port 16.7.16 n61 (PR#24 = squelette non testé + notre ingénierie) → mix 18-class. Chaque étape flash : checklist S22 (valeur vérifiée avant écriture + plan rollback).
5. **Murs qui restent VRAIS (inconnues d'ingénierie, pas impossibilités prouvées) :** shims SEP pour XNU 23/24/25 (le pont iOS 12↔iOS 16 est prouvé ; au-delà, les encodeurs v0 pourraient avoir disparu), deltas ABI kext 16→18, jetsam sur 1 Go avec un userspace prévu pour 3 Go, activation/App Store avec identité iPad (précédent à 13.7 seulement), PR#24 jamais booté. Échelle : semaines-mois. Zéro de ces murs n'est démontré infranchissable ; aucun projet ne l'a encore fait non plus.

**Verdict en une phrase : iOS 17 litéral = non (PAC, prouvé) ; un iPhone 6 qui fait tourner YouTube et YouTube Music en 2026 = chemin réel, documenté, débuté par la communauté, avec du vrai travail devant nous — et aucun mur prouvé entre nous et l'objectif.**

---

## 1. Le verdict pré-recherché : ce qui est FAUX, ce qui est JUSTE

Le verdict de nov. 2026 (dans le prompt) disait « 5 raisons dont CHACUNE est fatale seule ». Vérification point par point, preuves en main :

| # | Claim pré-recherché | Vérifié | Preuve |
|---|---|---|---|
| 1 | « iOS 17 exige A12+ ; iPhone 6 plafonné à 12.5.x » | **Vrai comme politique Apple, FAUX comme mur technique.** Le plafond officiel ne s'applique qu'aux restaurations Apple. La transplantation contourne : iOS 13.7→16.7.16 bootent déjà sur A8 (6 Plus). | repos/refract + repos/n61-patcher (clones, docs, issues) |
| 2 | « Tout iOS 17 est arm64e avec PAC → SIGILL sur A8 » | **Vrai pour les builds A12+, et c'est le seul vrai mur du verdict.** MAIS : les slices **arm64 sans PAC** d'iPadOS 17/18 existent (A10) et les kernels **tvOS 17/18/26 pour T7000 existent** (Apple TV HD). Le mur ne bloque que la route « userspace A12 », pas la route donors. | §4.1 + §3 |
| 3 | « Apple n'a jamais compilé iOS 17 pour l'A8 : aucun kernel, aucun rootfs » | **FAUX, et c'est LA découverte qui change tout.** Apple compile des kernels pour l'A8 en continu via tvOS : Apple TV HD (AppleTV5,3, CPID 0x7000, même T7000) reçoit tvOS 17.0→17.6.1, 18.x, et **26.6.1 signé le 26 oct 2026**. Rien à recompiler : tout est signé et téléchargeable légalement (IPSW que l'utilisateur se procure lui-même). | API ipsw.me + BuildManifest tvOS 26.6.1 extrait par range-requests (rapport critère-youtube §3) |
| 4 | « RAM : iOS 17 demande 3-4 Go » | **Démonstrativement faux comme mur dur.** L'iPhone 6 Plus (1 Go, même SoC) tourne sous iOS 16.7.16 avec GPU/caméra/audio. La RAM sur 17/18-class = pression jetsam réelle = ingénierie (retuning documenté par refract : « jetsam 以 N56 为底补入 D21 的键 »), pas une impossibilité. | refract docs/n56/16.md + 15.md |
| 5 | « Le kernel iOS 17 ne contient aucun driver plateforme A8, et l'ABI SEP ne matche pas » | **Moitié faux, moitié contourné.** Le kernel tvOS POUR T7000 contient les drivers plateforme A8 (c'est un kernel A8). Les drivers manquants se portent (méthode prouvée : PMU, audio CS42L67, baseband HSIC avec slots vtable corrigés, Wi-Fi 4345…). L'ABI SEP ne matche pas, certes — et refract a écrit le pont : **l'iPhone 6 Plus fait tourner iOS 16.7.16 sur son sepOS iOS 12** via shims kernel v0. | refract docs/n56/15.md, 16.md, conclusions.md |
| — | « GitHub = zéro projet réel de port d'iOS moderne sur appareil non supporté » | **FAUX, et gros.** Refract = exactement ça (iOS 16.7.16 sur A8 non supporté), fork n61-patcher = l'adaptation sur iPhone 6, PR#24 ouvert le jour même de cette mission. | §2 |

---

## 2. L'état de l'art découvert (les 4 projets, analysés code + historique + issues)

### 2.1 Refract — CelestialSayuki (github.com/CelestialSayuki/refract)

- **Ce que c'est :** framework Python (504 fichiers) qui porte des iOS de donors sur vieux Apple hardware. Cible actuelle : iPhone 6 Plus (n56, A8, iOS 12.5.8 natif conservé). 146 stars, push quotidien, auteur unique (étudiante UESTC), GPL-3.0.
- **Ce qui tourne sur n56 (docs + issues d'utilisateurs réels Skiawm91, Piggyhero2006, Anthony8036) :**

| iOS | Donors | Statut |
|---|---|---|
| 13.7 (17H35) | kernel+rootfs J96 (iPad mini 4) + drivers/ressources N66 (6s Plus) | ✅ complet (BT, baseband, NFC, Touch ID, Watch…) |
| 14.8 (18H17) | J96 14.8 + N66 14.8 | ✅ complet |
| 15.8.8 (19H422) | J96 15.8.8 + N66 15.8.8 | ✅ complet + palera1n rootless/rootful |
| 16.7.16 (20H392) | **kernel tvOS 16.6 J42d (Apple TV HD, A8)** + userspace **iPhone 8 Plus D21 (A11, arm64)** + drivers portés J96/N66/D21 | ✅ boot, tactile, display, **GPU AGX**, USB, Wi-Fi, BT, baseband, charge, audio, vibreur, NFC, caméra, capteurs, activation, Data chiffré, iCloud backup, JB rootless |

- **Mécanique (lue dans le code et les docs, pas devinée) :** chaîne gaster → iBSS → iBEC → DeviceTree → TrustCache → KernelCache, tout re-signé avec l'IM4M du tel ; dyld shared cache re-signé **16K→4K pages** avec cdhash refusés dans le TrustCache ; drivers adaptés par patch binaire (PMU D2207, audio CS42L67 avec profils ABI en JSON, vtables kext corrigées entre générations) ; **SEP iOS 12 conservé** avec ponts v0 + shims kernel (SKS31 v1→v0, kc.legacy_sep, kc.sks_rpc) ; DeviceTree reconstruit depuis le JSONC natif + donors ; TrustCache reconstruit en cohérence avec le rootfs ; decmpfs préservé (place disque critique sur 16 Go) ; install sur volumes APFS séparés (SystemA natif jamais touché).
- **Limite actuelle :** un seul appareil (n56) ; plafond = 16.7.16 (le dernier userspace **téléphone** arm64 — logique d'auteur). Pas de position publique sur 17/18.

### 2.2 n61-patcher — tlfares (github.com/tlfares/n61-patcher, fork de refract)

- **Ce que c'est :** l'adaptation iPhone 6 (n61) du framework, par un autre auteur, avec compte-rendu de tests réels sur un iPhone 6.
- **iOS 13.7 (master) :** boot, SpringBoard, **activation Apple réussie**, App Store (achats + téléchargements cloud), **Wi-Fi**, haut-parleur, vibreur OK ; Touch ID désactivé (erreurs transport SEP), micro et audio BT KO ; rootfs donor **J96 (iPad mini 4)** — donc un userspace **iPad** sur un iPhone, avec activation passée : **précédent crucial pour la route iPadOS 18**.
- **iOS 14.8 (branche port/n61-ios14, testée 2026-11-16) :** Home Screen + activation + Wi-Fi basique ; caméra noire, micro KO, Phone/Météo ne s'ouvrent pas. Expérimental.
- **Ce que ça prouve :** le delta n56→n61 (display 4,7", touch, ressources @2x, telephony Mav10, wallpapers) est gérable mais semé de pièges non triviaux (le catalogue wallpapers HEIC a gelé un tel ; les icônes Apple ont demandé un fix). Rien de mortel.

### 2.3 PR refract #24 — « feat(n61): iPhone 6 iOS 16.7.16 » (gieminhh)

- Ouvert **le 2026-12-07** (jour de cette mission), 56 fichiers, +835 lignes : `devices/n61.py`, `ports/n61.py` (ios15 + ios16 avec donors J96/N66/J42d/D21), whitelist donor n61, tests unitaires. **Fermé non-mergé** (« ? » de la mainteuse) ; cases « vérifié sur matériel » **non cochées** — c'est un squelette généré (branche `codex/…`), jamais booté.
- **Valeur pour nous :** départ de travail (GPL-3.0, réutilisable) — mais à traiter comme une hypothèse, pas une preuve. La mainteuse (issue #10) : « Need more assistance from the whole community » → la porte est ouverte pour un port n61 sérieux.

### 2.4 OrchardLinux/orchard + HoolockLinux — la voie Linux

- **Orchard** (250 stars, 2 168 commits en 6 semaines, 24 releases en 5 semaines) : Linux pour A5→A13. Sur n61 : display, tactile (apple_z2), **Wi-Fi WPA2+DHCP**, charge, USB-net prouvés en RAM-boot ; **audio haut-parleur+micro mesuré sur iPhone 6 dans la PR #659 du 07/12/2026** ; GPU : probe+Vulkan passent. **MAIS :** pas de décodeur vidéo matériel sur A8 (apple-vxd ne binde pas), **Firefox crashe à l'ouverture sur n61** (issue #593), projet lui-même juge Firefox « trop lourd pour 1 Go ». Tethered à vie (un ordinateur à chaque boot).
- **HoolockLinux** (Nick Chan) : chaîne open-source DFU→m1n1→Linux pour A7-A11+T2 (gaster, hBootPatcher patch signature/AES/IORVBAR, m1n1 mock-XNU + monitor-stub mock-KPP, DTS t7000-n61.dts). L'iPhone 6 y est appareil de première classe. **iboot_tracer** (iBoot pagetable + data-abort patcher, support T7000 éprouvé sur un vrai J42d) = notre outil de debug early-boot si le boot meurt avant XNU. Nécessite câble DCSD pour la sortie série.
- **Verdict Linux pour le critère final :** pas prêt (YouTube = décodage logiciel 360-480p max sur 2×1,4 GHz, navigateur instable sur 1 Go, YTM web hasardeux). À suivre (le projet avance à la semaine) mais **derrière** la voie iOS pour notre objectif précis.

---

## 3. Les données Apple qui rendent « 17+ » possible (vérifiées par API + BuildManifest)

| Brique | Ce qui existe | Signé aujourd'hui (2026-12-07) |
|---|---|---|
| Kernel A8 (T7000) | tvOS pour Apple TV HD (AppleTV5,3) : 16.6 → **17.0→17.6.1** → 18.x → **26.6.1 (23L781)** | ✅ 26.6.1 (26/10/2026) — dernier, tvOS 27 coupe l'Apple TV HD |
| sepOS A8 | sep-firmware **j42d** dans l'IPSW tvOS 26.6.1 (BuildManifest extrait par range-requests, ~300 Ko, zéro IPSW téléchargé pour ça) | ✅ (piste de remplacement du pont SEP iOS 12 — INPROUVÉE, le pairing SEP per-device est la question) |
| Userspace arm64 sans PAC | iPadOS 17.x et **18.7.12 (22H390)** pour iPad 7 (A10, iPad7,11) | ✅ 18.7.12 (09/11/2026) |
| Userspace **téléphone** arm64 | iOS 16.7.16 (20H392) iPhone 8 Plus (D21) — le dernier | ✅ (05/11/2026) |
| Userspace tvOS A8 | tvOS 26.6.1 complet pour AppleTV5,3 (arm64 sans PAC) | ✅ |
| Ligne iOS/iPadOS 26 | arm64e **uniquement** (A12+, PAC) — Liquid Glass inaccessible à l'A8 | — |

**Le mix recommandé (cible « critère YouTube ») :** kernel **tvOS 18.2.1 J42d** + userspace **iPadOS 18.7.12 iPad 7** (même génération Darwin 24 — le genre de mix que refract pratique déjà), puis bump kernel **tvOS 26.6.1** (Darwin 25.6) si le couple tient. Rappels : le mix inverse (userspace plus récent que kernel) n'est pas soutenu ; userspace iPad sur iPhone = précédent à 13.7 (tlfares, activation passée).

**Pourquoi pas « iOS 17 » exactement ?** iPadOS 17.x marche aussi comme userspace ( Darwin 23 avec kernel tvOS 17.6.1 = mix le plus « iOS 17 » possible). Mais YouTube exige ≥ 17.0 et montera encore : viser 18.7.12 donne des années de marge App Store pour le même effort de port.

---

## 4. Les angles du prompt, un par un

### 4.1 Angle 1 — Traduction arm64e→arm64 (Rosetta-like)

**MUR, prouvé instruction par instruction (rapport rapports/preuves-pac-ios17.md, commandes et sorties citées) :**

- **Preuve n°1 — aucun donor possible :** dans l'IPSW iOS 17.7 (iPhone XR, A12), le cryptex OS contient 58 fichiers de cache dyld : **tous `dyld_shared_cache_arm64e`, zéro slice arm64**. Aucun appareil de la ligne 17+ n'a jamais eu de build non-PAC.
- **Preuve n°2 — userspace :** 3413 dylibs extraites, **25 923 520 instructions PAC** (3,94 % du code ; 1 PAC / 25 instructions ; 2,80 % de formes TRAP sur ARMv8.0). Listings réels : `_write` = `pacibsp`+`retab` ; `objc_msgSend` = `autda`+`brab`+`autdb` ; libobjc signe des IMP en mémoire.
- **Preuve n°3 — kernel :** `com.apple.kernel` extrait du kernelcache iOS 17 = Mach-O arm64e, 71 171 PAC dans `__TEXT_EXEC` (3,69 %), `blraa`/`autda`/`xpacd` à l'appui ; kernelcache complet (avec kexts) : **561 245 PAC (6,44 %)**.
- **Contraste :** iOS 16.7.16 iPhone 8 Plus (le donor de refract, qui tourne sur A8) : cache 44/44 **arm64**, kernel arm64, **0 PAC sur 7,7 M d'instructions**. Le mur commence exactement à la ligne 17 — et il n'y a rien au-delà à transplanter depuis l'A12.
- **Coût d'émulation trap-per-PAC, mesuré puis recalé A8 1,4 GHz :** ~200–1500 cycles par PAC émulée in-kernel, ~5–8 µs via signal userland. À 2 % de PAC exécutées sur 10⁹–10¹⁰ instructions de boot : **+39 s à +10 min au boot, ×10–100 en régime permanent** → absurde. Nuance : les 9 formes hint (`pacibsp`…) sont NOP-sûres sur A8, mais les formes TRAP (2,8 %) tuent au premier appel.
- **État de l'art (sourcé) :** NOP-PAC documenté chez les émulateurs (HexHive/taemu : `retab`→`ret` ; QEMU TCG émule FEAT_PAuth) ; la scène tweak A11 sélectionne des slices arm64, elle ne NOP pas. Aucune traduction statique arm64e→arm64 complète n'existe, et le NOP ne passe pas à l'échelle iOS 17 : pointeurs signés **stockés dans les données**, chained fixups arm64e, `__PPLTEXT` immuable. arm64e est une ABI de pointeurs, pas juste des instructions.

**Verdict : mur réel pour la route « binaires A12 » — et inutile à casser, puisque les slices arm64 sans PAC d'iPadOS 17/18 et les kernels tvOS J42d existent (§3).**

### 4.2 Angle 2 — Transplantation (kernel A8 + userspace récent) : **LA VOIE QUI GAGNE**

Prouvée par refract jusqu'à 16.7.16 sur n56. Pour monter en 17/18-class, où exactement ça peut casser, dans l'ordre de probabilité :

1. **SEP/SKS :** le pont repose sur des encodeurs v0 « encore présents dans le kernel 16 » (docs 16.md). Dans XNU 23/24/25, leur existence est **l'inconnue n°1**. S'ils ont disparu : il faut un pont synthétique kernel-side (shellcode dans le KC, méthode déjà pratiquée : kc.sks_rpc écrit un traducteur v1→v0 dans le kernel). Piste bonus : le sepOS j42d de tvOS 26 (pairing SEP per-device = question ouverte).
2. **ABI kext :** chaque génération décale des slots vtable (documenté 15→16 : IONetworkController +2 slots, PDP controller réordonné). 16→18 = plus de du même. Méthode prouvée : profils ABI en JSON + patchs binaires.
3. **dyld shared cache :** re-sign 4K pages (outillage existant chez refract, `rootfs.dyld_cache`) + deltas de format de cache entre 16 et 18.
4. **Identité appareil :** userspace iPad sur iPhone — activation, App Store, identifiant produit. Précédent 13.7 (tlfares). Le product-id ne doit pas être falsifié (FairPlay refuse, -42052 documenté).
5. **RAM/jetsam 1 Go :** retuning documenté (n56-base + clés donor). Avec un userspace prévu pour 3 Go, ça sera serré mais c'est de l'ingénierie de réglage, pas un mur.
6. **Deltas n61 :** display 4,7"/touch (fait à 13.7/14.8 par tlfares), wallpapers (piège documenté), telephony (patch Mav10 documenté).

**Verdict : PAS DE MUR PRÉSENT. Du travail, des inconnues numérotées, une méthode prouvée à chaque étape.**

### 4.3 Angle 3 — Précédent A11 (iOS 16 sur iPhone X)

- iOS 16 sur iPhone X/8/8+ est **officiel** (A11 = arm64 sans PAC, soutenu jusqu'à 16.7.16). iOS 17 sur A11 : **jamais fait**, et pour une raison structurelle : il n'existe **aucun appareil tvOS à SoC A11** — donc aucun kernel donor moderne pour T8015. La route donors est A8-spécifique (Apple TV HD), et c'est pourquoi la communauté se concentre sur l'A8. L'A8 n'est pas « moins mort » que l'A11 par hasard : il a un jumeau vivant.
- Pour l'A11, la seule route 17+ serait XNU recompilé (angle 4) + userspace iPadOS 18 — mais ça n'est pas notre problème.

### 4.4 Angle 4 — Noyau seul (XNU/Darwin compilé pour A8, style S22)

- **Ce que ça donne :** exactement ce qu'on a eu sur le S22 : un Darwin nu qui boote, sans iOS (frameworks fermés). Utile pour du labo, inutile pour YouTube.
- **Ce qu'il apporte à NOTRE mission :** un plan B de patches kernel custom (si un shim v0 manque dans XNU 23/24, savoir compiler/lire XNU aide à écrire le shellcode), et la lecture des sources XNU pour comprendre les ABI (disponibles sur github.com/apple-oss-distributions, XNU 12377 pour Darwin 25).
- **Verdict :** subordonné à l'angle 2 — on ne recompile pas ce qu'Apple signe déjà pour notre SoC.

### 4.5 Angle 5 — Limites de checkm8 sur A8 (ce qu'on peut / ne peut pas)

**On peut (prouvé par refract/n61-patcher/hoolock, RAM-only) :**
- pwn DFU (gaster), patcher iBSS/iBEC **en mémoire** à chaque boot (tethered), booter n'importe quel kernelcache/DeviceTree/TrustCache re-signés avec l'IM4M du tel ;
- booter un ramdisk SSH (sshrd 12.5.8) qui lit/écrit l'APFS contrôlé ;
- charger le SEP explicitement depuis le flash (seputil) au moment choisi du ramdisk.

**On ne peut pas :**
- toucher au BootROM (immuable, checkm8 est un exploit mémoire, rien ne se grave — contrairement au S22/efuses) ;
- obtenir un boot **untethered** du système porté sans l'écrire sur le flash (et même écrit, le boot reste tethered : iBSS/iBEC patchés doivent être renvoyés à chaque démarrage — c'est le mode de vie assumé de refract/n61-patcher) ;
- réécrire les fuses/pairing SEP ; contourner l'Activation Lock (et on n'en a pas besoin : l'activation légitime passe, prouvé).

**Sécurité flash (la leçon S22 appliquée) :** les étapes boot/test sont RAM-only à 100 % (écran noir = re-DFU). Le seul acte dangereux = **l'écriture APFS lors de l'install** (volumes SystemB/DataB ; jamais SystemA natif ; restauration Finder possible comme plan d'effacement). Règle : chaque install = feu vert explicite + checklist valeur-à-écrire vs attendue + fsck_apfs pré-vol (espace documenté par refract : ~6,5-8 Go de système, 16 Go = très juste).

### 4.6 Angle 6 — Angles trouvés pendant la mission (le vrai but)

1. **Le kernel tvOS-A8 (LA découverte)** : Apple compile encore des kernels A8 aujourd'hui (tvOS 26.6.1, signé). Détruit le mur « aucun kernel moderne » et déplace tout le problème vers le userspace + shims.
2. **Le userspace iPad** : la seule slice iOS moderne sans PAC est iPad (A10). Précédent d'activation iPad-rootfs-sur-iPhone déjà prouvé à 13.7.
3. **Le sepOS j42d moderne** : candidat pour remplacer le pont SEP iOS 12 (à valider : pairing, signatures per-device).
4. **Le tvOS complet** : fallback exotique un-IPSW-zéro-delta (YouTube app existe en tvOS ; YTM non ; UI télécommande).
5. **L'app YouTube tourne déjà officiellement sur A8** (Apple TV HD sous tvOS 26) — Google juge le SoC apte en 2026.
6. **La faille du « hôte Linux x86_64 »** : l'écosystème réel (refract/n61-patcher) est macOS-first et l'outillage tourne natif sur Mac ARM ; le Mac est l'hôte, pas une VM (palera1n : les VM sans passthrough ne marchent pas). Go/no-go déjà provisionné (rapport hote-gonogo).

---

## 5. Plan recommandé (ladder, jalons et feux verts)

| Jalon | Contenu | Écriture flash ? | Feu vert requis ? |
|---|---|---|---|
| **J0 — GO/NO-GO (aujourd'hui)** | DFU visible (`05ac:1227`) + `irecovery -q` (CPID 0x7000, MODEL n61ap) + `gaster pwn` (« Now you can boot untrusted images. ») + `gaster readmem 0x100000280` | ❌ RAM-only | Mission déjà donnée ; classification commandes : rapport hote-gonogo §6 |
| **J1 — Ramdisk SSH 12.5.8** | `sshrd.sh 12.5.8` (boot ramdisk, lecture APFS, aucune écriture) | ❌ RAM-only | Oui (simple confirmation) |
| **J2 — Install iOS 13.7 n61** | n61-patcher `all --target n61-ios13` — chemin déjà prouvé sur un autre iPhone 6 par tlfares | ✅ (SystemB/DataB) | **OUI + checklist S22** (volumes cibles vérifiés, IM4M re-extrait, place disque fsck_apfs, plan rollback) |
| **J3 — Port 16.7.16 n61** | refract + PR#24 (à re-vérifier ligne par ligne) + expérience n61 tlfares | ✅ | **OUI + checklist** |
| **J4 — Mix 18-class** | kernel tvOS 18.2.1 J42d + userspace iPadOS 18.7.12 → **critère YouTube/YTM** | ✅ | **OUI + checklist** |
| **J5 — Bump kernel 26** | tvOS 26.6.1 si le couple Darwin 24.7/25.6 tient | ✅ | **OUI + checklist** |

À chaque jalon flash, pré-requis : backup des données du tel si importantes (il n'y en a pas — tel de labo), `state/IM4M.bin` re-extrait après toute restauration, TrustCache↔rootfs appariés (docs 13.md), et la checklist « valeur exacte qui sera écrite vs attendue » du S22.

Priorisation des composants pour le critère final : **Wi-Fi > display/tactile > audio > GPU > activation/App Store > caméra/senseurs (non-critères)**.

---

## 6. Ce qui peut encore tuer le projet (honnêteté complète)

1. **XNU 23/24/25 peut avoir supprimé les encodeurs SKS v0** → pont SEP à réécrire en shellcode synthétique (faisable — kc.sks_rpc le fait déjà pour 16 — mais c'est le chantier le plus risqué).
2. **L'écart userspace iPad 18 sur kernel tvOS** peut exiger des patches de glue (sandbox profiles, entitlements, MobileGestalt) que personne n'a cartographiés.
3. **1 Go de RAM avec un userspace conçu pour 3 Go** : boot probable, usage serré. YouTube 720p plausible, 1080p illusoire (software decode de toute façon sur ce mix — pas de décodeur vidéo A8 dans la ligne iOS non plus).
4. **PR#24 non testé** : chaque offset de patch n56→n61 est une hypothèse jusqu'au boot.
5. **Bus factor écosystème** : refract = une autrice très active ; si le projet s'arrête, on hérite du framework (GPL) mais on porte seul.
6. **Temps** : semaines-mois de travail sérieux. Aucune étape n'est « un dimanche après-midi ».

---

## 7. Rapports d'appui (dans rapports/)

- `hote-gonogo.md` — hôte, chaîne provisionnée, checklist J0 classifiée 🟢/🔵/🔴, gaster RAM-only prouvé au code.
- `critere-youtube-et-versions.md` — versions minimales YouTube/YTM (≥17.0), App Store vieux iOS, chronologie Wayback, BuildManifest tvOS 26.6.1.
- `orchard-analysis.md` — la voie Linux sur n61, ce qui marche, blockers.
- `hoolock-analysis.md` — chaîne Linux A8 open-source, iboot_tracer, croisements.
- `preuves-pac-ios17.md` — preuves instruction-level du mur PAC (58/58 fichiers arm64e, 25,9 M PAC userspace, 561 245 PAC kernel, contraste D21 = 0 PAC, coût d'émulation mesuré).
- `../notes/EVIDENCE-faits-verifies.md` — tous les faits + sources du tour 1.

---

## 8. Sources principales

- Repos clonés et lus : `repos/refract` (README, docs/n56/{13,14,15,16,README}.md, conclusions), `repos/n61-patcher` (README, docs/N61.md, branche ios14, targets), `repos/orchard`, `repos/iboot_tracer` + clones hoolock.
- GitHub API : issues/PR refract (#1-#24, PR#24 diff intégral dans `notes/pr24-n61-ios16.diff`), org OrchardLinux, org HoolockLinux.
- ipsw.me API (listes de builds par identifiant) : AppleTV5,3 (tvOS 16.6→26.6.1), iPad7,11 (→18.7.12), iPhone10,2 (→16.7.16), iPhone7,2.
- iTunes Lookup API + pages App Store FR/US (YouTube, YouTube Music) — 2026-12-07.
- checkra1n (tweet 2019 sur câbles USB-C) ; README palera1n (câbles, VM).
- Gist TaoEffects `b2698dae…` (passation S22 — la leçon).

*Mot de la fin : le verdict de nov. 2026 disait « impossible, 5 murs ». Un seul tient encore (PAC — et il ne concerne que la mauvaise route). Les quatre autres sont tombés en une journée de recherche, pas parce qu'on a voulu croire, mais parce qu'un étudiant chinois, un bricoleur de forks et une station Apple TV les ont déjà franchis. iOS 17 littéral : non. Un iPhone 6 qui lit YouTube en 2027 : un vrai projet, avec un vrai chemin.*
