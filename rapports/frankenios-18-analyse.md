# FrankeniOS 18 pour iPhone 6 (n61, A8/T7000) — analyse technique du mix final

**Date :** 8 décembre 2026 · **Auteur :** session Mistral Vibe (mission frankenios-18-analyse) · **Statut : finalisé**
**Périmètre :** analyse uniquement. Aucune commande contre un téléphone, aucun firmware SEP modifié, aucun processus persistant. Écriture limitée à ce fichier.
**Méthode :** API ipsw.me v4 + requêtes HTTP Range sur le CDN Apple (parsing des central directories zip, extraction d'entrées individuelles : kernelcaches, BuildManifests, DeviceTrees, dmg AppOS — **aucun IPSW complet téléchargé**, total tiré du réseau ≈ 320 Mo, tout supprimé ensuite) ; kernels décompressés (complzss LZSS via `repos/orchard/src/orchard/apple/lzss.py`, bvx2 LZFSE via `outils/lzfsedec`), parseur prelink ID/IDREF écrit pour l'occasion, capstone via le venv refract (lecture seule), scan PAC via `outils/scan_pac.py`, désassembleur des DT via `repos/refract/tools/devicetree_parse.py`.

---

## 0. TL;DR — le verdict, cash

1. **Le mix 18 existe, signé par Apple, et il est plus serré qu'on ne croyait.** Kernel tvOS 18.x j42d (A8) : extrait, arm64 cpusubtype ALL, **0 instruction PAC sur 6,4 M de mots** (18.2.1) et 6,5 M (18.6). Userspace iPadOS 18.7.12 (A10) : binaires du train 22H390 extraits, **arm64 subtype ALL, 0 PAC**. Tous les drivers plateforme A8 sont dans le kernel 18 (mesuré, §1).
2. **Découverte n°1 — le pairing parfait :** le kernel **de l'iPad 18.7.12 lui-même** est `xnu-11417.140.69.706.66~1` (Darwin 24.6.0, build du 21 juil 2026) — Apple livre déjà son userspace 18.7 avec un kernel plus ancien de sa propre ligne. Or **tvOS 18.6 j42d = `xnu-11417.140.69~6`** — exactement la même version XNU. Le mix recommandé n'est donc pas 18.2.1 mais **kernel tvOS 18.6 (22M84) + userspace iPadOS 18.7.12** : même Darwin, même XNU que le kernel natif d'Apple pour ce userspace (§3).
3. **Découverte n°2 — le mur pipeline AEA/WKMS :** tous les volumes système/cryptex des IPSW de la ligne 18 sont chiffrés **`.dmg.aea`** avec clés en dépôt chez Apple (`com.apple.wkms.url = https://wkms.sd.apple.com` + auth-data dans le header, aucune clé dans le BuildManifest). iOS 16.7.16 et iPadOS 17.7 = dmg **en clair**. Le port 18 exige donc une étape inédite : déchiffrer rootfs iPad + cryptex + rootfs tvOS (bundles GPU). C'est le seul obstacle réellement **nouveau** de tout le dossier (§2, §10).
4. **Le tueur n°1 du VERDICT §6.1 (SEP « encodeurs SKS v0 supprimés dans XNU 23+ ») est tombé** : le kext AppleSEPKeyStore de Darwin 24 contient **toutes** les fonctions encodeurs du contrat 16.6, recompilées à de nouvelles adresses — matching mnémonique 0,53–0,88 sur 11 fonctions (v0 et v1/v2/v3), table RPC passée de **73 à 82 méthodes externes**. La méthode refract (hook des sites modernes + corps v0 donnés par le kernel 19H422 + remap des externes) s'applique ; il faut re-dériver les adresses et vérifier les formats de requête (§4).
5. **Décodage vidéo : la vérité est contre-intuitive.** Le décodeur matériel **AppleVXD393 est dans le kernel tvOS 18** (v3.70, UserClient inclus) et **binderait sur le DT natif n61** (compatible `vxd,s5l8920x` = 2e chaîne du nœud `vxd` du DT réel de l'iPhone 6, mesuré). MAIS Apple lui-même fait tourner l'iPad 7 (A10) et l'iPhone 6s (A9) **en décodage logiciel depuis des années** (kernels 15.8.8/17.7/18.7.12 sans aucun kext décodeur, DT avec nœud vxd non bindé, AVE2 = encodeur pur, 0 chaîne « decode » — mesuré). Donc l'userspace iPad 18.7.12 n'a **pas** de chemin VXD : YouTube sur le mix = décodage logiciel H264 (480–720p sur A8), comme le disait le VERDICT §6.3. Le hw-decode reste débloquable en greffant la stack userspace tvOS — optimisation tardive, pas un blocker (§5).
6. **Le LSE revient :** l'userspace 16 (D21) inline des atomiques ARMv8.1 (LSE) que l'A8 n'a pas ; refract a écrit un **émulateur in-kernel** (`patches/n56/ios16/impl/kc/lse_emul.py` — hook EL0 undefined-instruction, décode LDADD/CAS/SWP…, émule en LDAXR/STLXR). L'userspace A10 18.7.12 en dépend au moins autant. Ce patch se reporte au nouveau hook site (§10).
7. **Verdict 17 vs 17.7.10 vs 18 : la question est mal posée.** Pour l'iPad 7, le dernier 17.x est **17.7 (21H16)** — la ligne 17.7.x de sécurité n'existe que pour A12+. 17.7 a un avantage démontrable unique : **dmgs en clair** (pas d'AEA). 18.7.12 a la marge App Store. Verdict tranché : **18.7.12 comme cible, 17.7 comme plan B pipeline si l'AEA bloque** (§9).
8. **Aucun mur dur n'apparaît au niveau boot.** Le travail est du même type que le port 16 (réussi sur n56) : re-dériver des contrats binaires (SKS, sandbox, activation, DT xnu-24, vtables kext), réutiliser le reste tel quel. Deux chantiers sont entièrement faisables **dès aujourd'hui avec les fichiers locaux** (§10) : le diff sandbox ipad7c↔j42d et la re-dérivation SKS sur 22M84 — les deux kernels sont déjà sur ce Mac.

---

## 1. Q1 — Kernel tvOS 18.2.1 j42d : existence, build, taille, drivers A8

### 1.1 Existence et builds (API ipsw.me v4, requêtes du 8 déc 2026)

`https://api.ipsw.me/v4/device/AppleTV5,3?type=ipsw` — AppleTV5,3 = Apple TV HD, board `J42dAP`, platform `t7000`, cpid `28672` (même silicium que n61).

| Build | Version | Sortie | Signé | Taille IPSW (HEAD CDN) |
|---|---|---|---|---|
| 22K155 | tvOS 18.2 | 2024-12-11 | non | — |
| **22K160** | **tvOS 18.2.1** | **2025-01-16** | **non** | **4 792 547 084 octets** |
| **22M84** | **tvOS 18.6** | **2025-07-29** | non | 4 803 883 227 octets |
| 23L781 | tvOS 26.6.1 | 2026-10-26 | **oui** | 5 269 474 064 (cf. critere-youtube §4.2) |

Signés aujourd'hui pour AppleTV5,3 : **26.6.1, 13.4.8 (17M61), 10.2.2 (14W756)** uniquement. Le statut non-signé de 18.x est **sans effet** pour refract : le kernelcache est re-signé avec l'IM4M du téléphone au boot tetheré (checkm8), aucune requête TSS n'est impliquée. À documenter une fois pour toutes.

Le BuildManifest 18.2.1 (extrait par range, 6 676 octets déflatés → 146 567) : `ProductVersion 18.2.1`, `ProductBuildVersion 22K160`, `SupportedProductTypes ['AppleTV5,3']`, DeviceClass `j42dap`, `KernelCache → kernelcache.release.j42d`, `SEP → Firmware/all_flash/sep-firmware.j42d.RELEASE.im4p` (2 035 964 octets), chaîne de boot complète (LLB, iBoot, iBSS/iBEC j42d).

### 1.2 Tailles mesurées des kernelcaches

| Kernel | Entrée zip (csize → usize) | IM4P décompressé (kernel.raw) | Compression |
|---|---|---|---|
| tvOS 16.6 20M73 (local, `repos/refract/ipsw/AppleTV5,3_16.6_20M73_Restore.ipsw`) | — | **38 617 088 octets** | complzss (LZSS), payload à 0x3f |
| tvOS 18.2.1 22K160 | 19 311 921 → 20 590 863 | **41 926 656 octets** | complzss (LZSS), payload à 0x3f |
| tvOS 18.6 22M84 | 19 680 857 → 20 954 820 | **42 434 560 octets** | complzss (LZSS) |
| iPadOS 18.7.12 22H390 (ipad7c, A10 — pour comparaison) | 17 194 515 → 17 218 386 | **48 562 204 octets** | **bvx2 (LZFSE)** |

Header Mach-O de chaque kernel : `magic MH_MAGIC_64, cputype ARM64 (0x100000C), cpusubtype 0x0 (ALL)`, filetype 2, **format prelink ancien** (kexts dans `__PRELINK_INFO` plist — pas de FILESET contrairement à iOS 17+ A12). `cpusubtype ALL` = compilé ARMv8.0 sans aucune extension — exactement ce que l'A8 exige. **Scan PAC (`outils/scan_pac.py`, méthode validée 1:1 dans preuves-pac §1.2) : tvOS 18.2.1 = 0 PAC / 6 410 240 mots ; tvOS 18.6 = 0 PAC / 6 496 256 mots ; iPad 18.7.12 = 0 PAC / 7 159 808 mots.**

Chaîne de version (strings kernel) :
- tvOS 18.2.1 : `Darwin Kernel Version 24.2.0: Sat Nov 9 23:49:28 PST 2024; root:xnu-11215.63.2~3/RELEASE_ARM64_T7000`
- tvOS 18.6 : `Darwin Kernel Version 24.6.0: Mon Jul 14 17:56:14 PDT 2025; root:xnu-11417.140.69~6/RELEASE_ARM64_T7000`
- tvOS 16.6 : `Darwin Kernel Version 22.6.0 … xnu-8796.143.1~1/RELEASE_ARM64_T7000`

### 1.3 Drivers A8 — inventaire complet (parseur prelink ID/IDREF)

Nombre de kexts : tvOS 16.6 = **163** ; tvOS 18.2.1 = **165** ; tvOS 18.6 = **166** ; iPad 18.7.12 = 228 ; D21 16.7.16 = 240. Comparaison des drivers critiques A8 (extraction `_PrelinkInfoDictionary`, versions = `CFBundleVersion`) :

| Kext | 16.6 (20M73) | 18.2.1 (22K160) | 18.6 (22M84) | Bind A8 |
|---|---|---|---|---|
| AppleD2186PMU (PMU n61/n56) | v1.0.1, 8 678 o | v1.0.1, 8 576 o | v1.0.1, 8 512 o | `IONameMatch pmu,d2186` — DT n61 ✓ |
| **AppleVXD393 (décodeur vidéo H264/MPEG4)** | v3.66, 139 224 o | **v3.70, 138 400 o** | v3.70, 138 358 o | `IONameMatch vxd,s5l8920x` — DT n61 ✓ (§5) |
| AppleAVEH7 (encodeur) | v460.1.0, 576 037 o | v460.4.0, 596 549 o | v460.4.0, 596 491 o | `IONameMatch ave,t7000` |
| AGXG4P (GPU kernel) | v25, 70 072 o | v30.1, 72 127 o | **v30.4**, 71 999 o | `IONameMatch gpu,t7000` — DT n61 ✓ |
| AGXFirmwareKextG4P | v25, 116 404 o | v30.1, 116 412 o | v30.4, 116 412 o | — |
| AppleBCMWLANCore (Wi-Fi) | v1.0.0, 531 761 o | v1.0.0, 538 386 o | v1.0.0, 540 677 o | + BusInterfacePCIe + Hashstore présents |
| AppleMultitouchSPI / Driver (tactile) | v6000.30 | v8220.33 | v8240.1 | SPI, IONameMatch par DT |
| AppleSEPManager / SEPKeyStore / SEPCredentialManager | 82 300 / 15 025 / 36 371 o | 94 020 / **19 092** / 40 868 o | 94 084 / **19 060** / 40 872 o | §4 |
| AppleUSBHSIC + AppleHSICEthernet (bus baseband) | 7 300 / 11 740 o | 7 302 / 11 748 o | idem | 16 : HSIC cellulaire porté depuis 15 (16.md) |
| AppleAE2Audio / IOAudio2Family / IOAudioCodecs | v200.1 | v400.1 | v440.2 | CS42L67 côté userspace/DT |
| AppleSerialShim / IOSlaveProcessor / IOAcceleratorFamily2 / IODisplayPortFamily | présents | présents | présents | — |

**Verdict Q1 : le kernel tvOS 18 contient la totalité de la plateforme A8 dont l'iPhone 6 a besoin — strictement le même jeu que le kernel 16.6 qui fait déjà tourner le mix 16 sur n56, aux versions près.** Les versions ont bougé là où il faut s'attendre à du travail (AGX 25→30.4, Multitouch 6000→8240, AE2Audio 200→440) ; les kexts « stables » n'ont pas bougé (PMU D2186, SEPManager, HSIC, WLANCore). Les drivers manquants pour un iPhone (baseband HSIC cellulaire, SN2400, audio CS42L67, caméra, ALD/backlight…) se portent depuis les kernels 15.8.8/16.7.16 **déjà présents localement** — la méthode transplant est outillée (`patches/n56/ios16/impl/kc/transplant/`, profils ABI JSON documentés dans 15.md/16.md).

---

## 2. Q2 — Userspace iPadOS 18.7.12 : existence, build, dyld cache arm64 non-PAC

### 2.1 Existence (API + BuildManifest)

`iPad7,11` (iPad 7 WiFi, board `J171AP`, platform `t8010`, cpid `32784`) : **seul firmware signé = 18.7.12 (22H390, sorti le 9 nov 2026)** — l'entrée la plus récente de 101 firmwares. URL CDN : `https://updates.cdn-apple.com/2026WinterFCS/97c69315-…/iPad_10.2_18.7.12_22H390_Restore.ipsw` (7 891 278 721 octets).

BuildManifest (extrait range, 23 800 → 391 212 octets) : `ProductVersion 18.7.12`, `ProductBuildVersion 22H390`, `SupportedProductTypes ['iPad7,11','iPad7,12']`, identités j171ap/j172ap. Manifeste j171ap : `OS → 094-32804-046.dmg.aea` (5 905 580 032 o), **`Cryptex1,SystemOS → 094-33089-046.dmg.aea` (1 610 612 736 o — c'est là que vit le dyld cache)**, `Cryptex1,AppOS → 094-32850-046.dmg` (16 777 216 o, **clair**), `KernelCache → kernelcache.release.ipad7c`, `SEP → sep-firmware.j171/j172.RELEASE.im4p`, plus AOP, ICE18 bbfw, Stockholm5 sefw, J171/J172 Multitouch, `Firmware/ave/AppleAVE2FW_H9.im4p`.

### 2.2 Le mur AEA/WKMS (mesuré)

Header du `094-33089-046.dmg.aea` (2 048 octets tirés du zip) : magic **`AEA1`**, attributs `com.apple.wkms.url = https://wkms.sd.apple.com` et `com.apple.wkms.auth-data = Co4DDbADKelDDcelZW6hmf3XCWCi7t6267AZ1LPoFdIv4OVZxJUouPiGW3KA/OaZB+…`. **Aucune clé dans le BuildManifest** (grep de tous les `<key>` : aucun champ de clé de volume). Même chose pour tvOS 18.2.1 (`092-08233-171.dmg.aea`, 4 429 185 024 o) et tvOS 18.6 (`043-17633-092.dmg.aea`).

Comparatif mesuré du chiffrement des IPSW :
| Ligne | Volume système | Format |
|---|---|---|
| iOS 16.7.16 (20H392, local) | `087-86588-047.dmg` (2,74 Go) | **clair** (unzip local) |
| iPadOS 17.7 (21H16) | `044-17597-018.dmg` (5,15 Go) + cryptex `044-18090-018.dmg` (3,3 Go) | **clair** (central directory parsé) |
| tvOS/iPadOS 18.x | `*.dmg.aea` | **chiffré AEA, clés WKMS** |

Conséquence : le dyld cache d'18.7.12 (dans le cryptex AEA) **ne peut pas être extrait ni scannés aujourd'hui** — le « vérifie comme dans preuves-pac » demandé se heurte au chiffrement at-rest. La vérification sera à refaire le jour où la clé WKMS est obtenue (§10, M0).

### 2.3 Preuves binaires de l'ABI arm64 non-PAC du train 22H390

Trois preuves indépendantes, mesurées :

1. **Le kernel du même IPSW** (même train, même ABI userspace) : `kernelcache.release.ipad7c` décompressé (bvx2, 48 562 204 o) = Mach-O **arm64 cpusubtype ALL**, **0 PAC / 7 159 808 mots** (scan_pac).
2. **Le volume `Cryptex1,AppOS` est en clair** — monté en lecture seule : les exécutables du train 22H390 sont des fat **[arm64 + arm64e]**. Slice arm64 de `/usr/libexec/webpushd` extraite (`lipo -thin arm64`) : `MH_MAGIC_64, cputype ARM64, cpusubtype ALL (0x00), EXECUTE, PIE`, `Identifier=com.apple.webpushd`, **0 PAC**. Idem `com.apple.Safari.History`, `AuthenticationServicesAgent`, `safarifetcherd`, etc. Les binaires standalone portent la slice arm64 non-PAC ; le dyld cache des appareils A10 est nécessairement la variante arm64 (precedent D21 : 44/44 fichiers arm64, preuves-pac §5.1).
3. **Argument hardware** : 22H390 tourne sur l'iPad 7 (A10, pas de FEAT_PAuth) chez Apple — un userspace PAC n'y survivrait pas au premier `retab` (preuves-pac §3).

**Verdict Q2 : oui, arm64 non-PAC, prouvé au binaire près sur tout ce qui est accessible ; le cache lui-même est derrière l'AEA (travail de vérification différée documenté en §10).**

---

## 3. Q3 — Écart ABI kernel Darwin 24.x (tvOS 18) ↔ userspace Darwin 24.7 (iPadOS 18.7.12)

### 3.1 Les versions exactes (mesurées dans les kernels)

| Brique | Darwin | XNU | Build |
|---|---|---|---|
| tvOS 18.2.1 j42d (cible initiale de la mission) | 24.2.0 | **xnu-11215.63.2~3** | 22K160 (9 nov 2024) |
| **tvOS 18.6 j42d (recommandé)** | **24.6.0** | **xnu-11417.140.69~6** | 22M84 (14 juil 2025) |
| **Kernel de l'iPad 18.7.12** (dans l'IPSW userspace !) | 24.6.0 | **xnu-11417.140.69.706.66~1** | 22H390 (21 juil 2026, respin) |

**Le fait décisif : Apple livre lui-même 18.7.12 avec un kernel qui n'est PAS le plus récent de la ligne — un respin du 11417.140.69 de juillet 2025.** Le precedent refract 16 (kernel tvOS 16.6 = XNU-8796 de juin 2023 + userspace 16.7.16 de mai 2026, qui **boote**) est donc la réplique exacte de ce qu'Apple fait en interne. Et il existe un kernel tvOS A8 **sur la même version XNU** que le kernel natif de l'userspace cible : tvOS 18.6. Le mix `kernel 18.6 j42d + userspace 18.7.12` réduit l'écart kernel↔userspace à ce qu'Apple pratique lui-même (24.6 ↔ 24.7, même XNU-11417). **Recommandation : remplacer 18.2.1 par 18.6 comme kernel donor** — même génération, mais même ligne XNU au lieu de deux lignes plus tôt.

### 3.2 Ce que le userspace 18.7.12 demande que le kernel tvOS 18.6 n'a pas (analyse par sous-système, modèle 16)

- **Sandbox (le n°1 mesurable)** : le kernel tvOS embarque une collection de profils built-in **sans les profils des démons iPadOS** ; le mix 16 l'a prouvé douloureusement (« CommCenter RootDomainUserClient… failed MACF », rounds 29/30) et l'a résolu par **échange de la collection complète** contre celle du kernel iPhone (16 : `kc.sandbox_collection` — collection iOS 0xcf95b octets contre tvOS 0xa528c, fonction de chargement byte-identique hors champs PC-relatifs). **Pour 18 : même opération avec la collection du kernel ipad7c — les DEUX kernels (ipad7c et j42d 18.6) sont déjà extraits sur ce Mac, le diff peut être fait aujourd'hui.** + `kc.sandbox_builtin` (fallback « pas de profil ») et `kc.sandbox_platform` (profils de plateforme) à re-dériver pour 24.6.
- **Entitlements/AMFI/TrustCache** : rien de spécifique à 18 au-delà du 16 : TrustCache reconstruit en cohérence avec le rootfs (impl/trustcache), codesign 4K (le kernel A8 ne valide que des pages 4K — `cs_validate_codedirectory`), bootargs `amfi_get_out_of_my_way=1` disponibles (n61-patcher `targets/n61_ios13.py:40`). L'outil de re-sign 4K du cache (`rootfs/dsc_resign.py` : parse SuperBlob 0xfade0cc0, CodeDirectory, recalcul des slots) devra être re-validé contre le format du cache 18 (à vérifier à la première extraction — l'entête signature est auto-descriptif, risque faible).
- **dyld closures / SystemVolumeCryptex** : l'userspace 18 vit dans un cryptex monté au boot ; le mix 16 (qui vivait déjà en monde cryptex depuis iOS 16) a fonctionné en écrivant le rootfs sur volume APFS standard avec `launchd_cache`/`dsc_deploy`. Le kernel 24.6 mount le cryptex via `APFS,Role` volume (les rôles System/Data/Preboot sont les mêmes qu'en xnu-22 ; la différence 16→24 est le **nom des volumes** `disk1sN` déjà géré par `dt.xnu22`/`boot_volumes` — à re-vérifier pour xnu-24, adaptation triviale de `rd=`).
- **LSE** : le point ABI userspace→kernel le plus concret : l'userspace 16 inline des LSE ARMv8.1, l'A8 trappe, refract a écrit l'émulateur EL0 in-kernel (`lse_emul.py`, hook `handle_uncategorized`, cave + table copyio agrandie). Le kernel 24.6 a le même mécanisme d'exception — **hook site à re-dériver, mécanisme identique**. L'userspace A10 (18.7.12) utilise LSE au moins autant (compilé pour A10 = ARMv8.1).
- **Syscalls/Mach/IOKit user clients** : stables au sein de Darwin 24 (l'iPad 18.7.12 tourne sur xnu-11417.140.69 — preuve de compatibilité intra-ligne par Apple lui-même). Le mix 18.6-kernel évite tout saut de version XNU.

**Verdict Q3 : l'écart est de même nature que celui que refract a déjà franchi (kernel 22.6 ↔ userspace 22.7). Avec le kernel 18.6, l'écart tombe à exactement l'écart qu'Apple pratique en interne pour ce userspace. Le chantier dominant est l'échange sandbox (faisable maintenant, fichiers en main) + re-dérivations d'adresses (mécanique).**

---

## 4. Q4 — SEP/SKS : les encodeurs v0 existent-ils encore dans Darwin 24 ?

C'était le risque n°1 du VERDICT §6.1. Réponse mesurée, en trois temps.

### 4.1 Rappel du contrat 16 (source : `patches/n56/ios16/impl/kc/sks_contract.py`, vérifié byte-exact sur le kernel local)

- 8 sites d'encodage « modernes » à hooker (`MODERN`, adresses unslid 20M73, ex. `file_op_v1 = 0xfffffff006695e38`), chacun validé par ses 16 octets stock (`STOCK`). **Vérifié aujourd'hui : les 8 sites matchent byte-exact dans le kernel.raw local** (sanity check de mon extraction).
- Corps v0 natifs restants en 20M73 : `media_create (0xfffffff006699b04)`, `media_unwrap (0xfffffff006699fc4)`, `backup_rewrap (0xfffffff0066981f0)` ; les corps v0 de SKS 9/15/16/61 **ont déjà été supprimés par Apple en 20M73** (`V0 = dict(file_op=None, file_wrap=None, file_unwrap=None, sks61=None)`) — refract les copie depuis le kernel iOS 15.8.8 19H422 (`V0_DONOR`, `ipsw/cache/derived/ios15-19H422/j96/kernel.raw`, présent localement) dans une cave `__PLK_TEXT_EXEC`, avec remap des références externes par alignement de séquences b/adrp (`sks_rpc.py::donor_map`).

### 4.2 Mesures sur Darwin 24 (kernels tvOS 18.2.1 et 18.6 extraits)

Le kext AppleSEPKeyStore (header `__PRELINK_TEXT`, code dans `__PLK_TEXT_EXEC`) :

| | 16.6 | 18.2.1 | 18.6 |
|---|---|---|---|
| Taille kext (header) | 15 025 o | 19 092 o | 19 060 o |
| `__TEXT_EXEC` | 0xfffffff00667c000 / 0x318e0 | 0xfffffff006603000 / 0x37090 | 0xfffffff0065f9000 / 0x34490 |
| Table méthodes externes (pointeurs dans `__DATA_CONST`) | **73** | **82** | (non comptée, même structure) |
| Identité de mots 4-octets 16.6↔18.2.1 | — | **35,7 %** (18 092/50 744) | — |

La surface RPC a **cru** (73→82 méthodes) ; le kext a grossi de 27 % ; 35,7 % des mots sont restés identiques — recompilation majeure mais même organe.

**Matching mnémonique (capstone, fenêtre glissante sur tout le code SKS 18.2.1, normalisation par mnémoniques)** de chaque fonction du contrat 16.6 :

| Fonction 16.6 | meilleur ratio 18.2.1 | meilleur ratio 18.6 |
|---|---|---|
| v3_file_wrap | **0,88** | 0,83 |
| v0_media_unwrap | **0,85** | 0,63 |
| v1_media_unwrap | 0,84 | 0,76 |
| v1_sks61 | 0,83 | 0,79 |
| v0/v1_backup_rewrap | 0,80 / 0,81 | 0,77 / 0,74 |
| v1/v2_file_op | 0,80 / 0,81 | 0,61 / 0,66 |
| v0/v1_media_create | 0,73 / 0,76 | 0,62 / 0,56 |
| v2_file_unwrap | 0,62 | 0,53 |

**Toutes les fonctions — y compris les formes v0 — existent recompilées dans Darwin 24** (cluster 18.2.1 : ~0x1d540–0x233c0 du `__TEXT_EXEC` SKS ; cluster 18.6 : ~0x13880–0x31900). Les corps v0 ne sont **pas byte-identiques** (registres/offsets changés — cherché par fenêtres 32 octets et corps complets : aucun match exact).

### 4.3 Ce que ça change pour le port

1. Le risque « Apple a supprimé la machinerie SKS » est **écarté** au niveau atteignable sans exécution : encodeurs modernes et formes v0 présents, dispatch intact et étendu.
2. Le contrat 22M84/22K160 doit être **re-dérivé** : nouvelles adresses des sites modernes, nouveaux octets STOCK, nouvelles bornes des corps. La méthode est exactement celle de `sks_contract.py` (signature + vérification avant écriture) et de `sks_rpc.py::donor_map` (alignement des séquences de références externes pour mapper les externes du donor 19H422 vers 24.6). **Faisable dès aujourd'hui sur les kernels locaux.**
3. Les **formats de requête** sont la vraie inconnue : si Apple a bumpé certaines opérations en v4/v5 (l'ajout de 9 méthodes externes le suggère), les wrappers `sks_rpc.S` (qui réordonnent les champs par version : v1 = v0 + blob volume, v2 = blobs supplémentaires, v3 = wrap fusionné avec flags `0x1c→0xc`…) doivent être étendus. C'est du même ordre que le travail déjà fait pour 20M73 (où le contrat 15→16 avait déjà changé : « 20M73 removed the file v0 bodies »).
4. Le reste de la stack SEP (sep_endpoint, sep_credential, sks_data, art_wait, rtbuddy_legacy, legacy_sep — tous dans `impl/kc/`) : mêmes mécanismes, adresses à re-dériver. Le SEP lui-même (iOS 12 du téléphone) ne change pas — le pont v0 reste la cible.

**Verdict Q4 : RISQUE FORTEMENT RÉDUIT par la preuve. La machinerie est là ; reste de la dérivation binaire mécanique, outillée, déjà pratiquée une fois. Le seul point non prouvable statiquement : les formats de requête exacts de 22M84 — vérifiables au premier boot (les erreurs SEP se lisent en série, cf. 16.md : `e007c00d`, MBError 209).**

---

## 5. Q5 — Décodeur vidéo VXD : présent, bindable… et inutilisable par l'userspace iPad (comme chez Apple)

### 5.1 Le kernel tvOS 18 a le décodeur A8, complet

`com.apple.driver.AppleVXD393` dans tvOS 18.2.1 (v3.70, 138 400 o, addr `0xfffffff005b959c0`) et 18.6 (`0xfffffff005b695c0`, 138 358 o). Strings du kext : sources XBS `AppleVXD393.cpp`, `AppleVXD393UserClient.cpp`, `IMG/codec/h264/CH264Decoder.cpp`, `IMG/codec/mpeg4/…`, `IMG/msvdx/msvdx_init.c` — c'est le MSVDX IMG (H264 + MPEG4 ; pas d'HEVC sur A8). Personality : `IOClass AppleVXD393, IOProviderClass AppleARMIODevice, IONameMatch ['vxd,s5l8920x']`.

**Binding sur le vrai DT n61 (mesuré)** : le DeviceTree natif n61 (extrait de l'IPSW 16H88, présent dans `repos/refract/ipsw/cache/derived/ios15-19H422/n61/DeviceTree.jsonc`) contient le nœud `vxd` : `compatible = "vxd,t7000\0vxd,s5l8920x\0"`, `vxd-version = 5`, `device_type = "vxd"`. La seconde chaîne compatible matche l'IONameMatch du kext **exactement** — le même mécanisme par lequel le mix 16 actuel charge déjà ce kext sur n56 (le kext est déjà dans le kernel 16.6 que refract boote ; il est simplement inutilisé).

### 5.2 La contre-preuve : comment Apple décode sur A9/A10

Mesuré sur quatre plateformes :

| Plateforme | Nœud vxd dans le DT | Kext décodeur dans le kernel | Conséquence |
|---|---|---|---|
| iPad 7 (j171ap, **18.7.12**) | **oui** (`vxd,t8010\0vxd,s5l8920x`, vxd-version=10, `h264-playback-level=42`, perf-states, pas de status disabled — DT extrait) | **AUCUN** (228 kexts passés en revue ; AppleAVE2 = 682 074 o, **0 chaîne « decode »** ; AppleJPEGDriver ; M2Scaler — c'est tout) | décodage logiciel |
| iPad 7 (**17.7**, 21H16) | oui | **AUCUN** (kernel extrait : AVE2 + JPEG seulement) | décodage logiciel |
| iPhone 6s Plus (n66, **15.8.8**) | oui (`vxd,s8000\0vxd,s5l8920x`) | **AUCUN** (seul AppleAVEH8) | décodage logiciel |
| iPhone 8 Plus (d21, 16.7.16) | nœuds `avd` **et** `vxd` (`avd,t8015`, `vxd,t8015`) | **AppleAVD** (461 072 o, IONameMatch `['avd,s5l8920x','avd,t8020','avd,t8030','avd,t8101','avd,t8103']`) + AVE2 | hardware AVD |

**Apple laisse le bloc VXD de l'A9/A10 non bindé depuis des années et décode en logiciel sur ces appareils ; seul tvOS (machine à décoder) bind encore VXD393.** (L'AVD arrive avec l'A11.)

### 5.3 Conséquence pour le mix 18 sur n61

- **Userspace** : VideoToolbox/AVPlayer de l'iPad 18.7.12 est compilé pour une plateforme (A10) dont le kernel n'expose **aucun** décodeur matériel → sa stack n'a **pas de chemin VXD393** (elle ne pourrait pas l'utiliser plus que le fait un iPad 7 d'Apple). → **YouTube/YTM sur le mix = décodage logiciel H264** : sur A8 2×1,4 GHz avec 1 Go, viser 480–720p (cohérent avec VERDICT §6.3). YTM (audio) : sans objet.
- **L'option matérielle existe et est documentée** : greffer la stack userspace tvOS 18.6 (AppleGVA + bundles décodeur du volume tvOS, **AEA-chiffré**) pour piloter le VXD393 déjà bindé dans le kernel. Risques : version GVA 18.6-tvOS vs frameworks 18.7-iPad, AEA. C'est une **optimisation post-critère**, pas un blocker.
- Note encodeur : AppleAVEH7 (460.4) présent dans le kernel tvOS 18 — l'iPhone 6 a un nœud `ave,t7000` dans son DT (même mécanique).

**Verdict Q5 : le driver est présent et binderait (preuve compatible DT), mais l'userspace iPad ne l'utilisera pas — exactement comme le fait Apple sur A10. Le critère YouTube passe en décodage logiciel ; le VXD est un bonusà greffer plus tard.**

---

## 6. Q6 — Activation / App Store sur le mix 18

### 6.1 Le précédent (sources locales)

- **n61-patcher 13.7 (tlfares)** : rootfs donor **J96 (iPad mini 4)** sur iPhone 6 — **activation Apple passée** + App Store opérationnel (README + targets/n61_ios13.py : donors J96 17H35). Preuve qu'une identité MobileGestalt « iPhone » avec un rootfs iPad passe l'activation.
- **refract 16 (n56)** : activation ✅ avec userspace D21 (16.md, tableau « 现状 »), via le patch **UIK** : `patches/n56/ios16/impl/rootfs/activation.py` — le SEP iOS 12 ne supporte pas les UIK « système » de mobileactivationd ; le patch réécrit 5 sites d'appel (`UIK_CALLS = 0x100042F80, 0x1000070AC, 0x100021124, 0x100021164, 0x10002C948`), redirige `aks_system_key_operation` (0x1000908bc) vers un stub `SecKeyCopySystemKey`, et injecte `usr/lib/n56-mobileactivation.dylib` (activation_uik.m) qui sert des clés SEA de référence (`Library/uik/n56-*.key`). Garde-fou : `SOURCE_SHA256` du mobileactivationd 20H392 vérifié avant patch.

### 6.2 Équivalent 18 — risques identifiés

1. **mobileactivationd 18.7.12 = nouveau binaire** (le patch 16 est verrouillé sur le sha 20H392) → re-dériver les sites UIK dans le binaire 18 (méthode identique : localiser les appels `aks_system_key_operation`/`SecKeyCopySystemKey`, patcher `mov w0,#2 → #-2`, injecter la dylib). Le binaire est dans le volume AEA → dépend du chantier M0. Risque : le flux d'activation 18 peut utiliser des chemins supplémentaires (nouveaux types de clés) — se voit au premier boot en série.
2. **MobileGestalt / fichiers de modèle** : l'overlay `avgestalt` (16 : table `_devices` d'AVGestalt dans le dyld cache, entrée J71s renommée `N56-N61-J71t-J72t` + 16 valeurs caméra éditées, offsets dérivés de `AVGestaltGetDeviceFeatures`) devra être refait **contre le cache 18.7.12** — avec un avantage : le donor étant l'iPad 7 lui-même, **la table contient nativement l'entrée `J171`** (le hardware de l'userspace est enfin le bon hardware donor) — il reste à renommer en N61 et rabaisser les valeurs A10 vers A8 (les 16 clés caméra du patch 16 sont la liste de travail). Même logique pour CMCapture (`camera.py` : table capacité N61 native), CommCenter (`telephony.py` : le rootfs D21 n'avait pas N56 → le patch fait identifier D21 ; **le rootfs J171 a son entrée native**, plus proche), thermal (`thermal.py` : ThermalMonitor embarqué modèle n61), jetsam (base D21 → base J171 + clés N61).
3. **App Store** : l'installation se décide sur la version déclarée (SystemVersion 18.7.12 ≥ 17.0 ✓, marge jusqu'au prochain cran Google ~2027-28) et l'identité vue par le store (deviceClass iPhone via MobileGestalt — le DT reste n61ap ; precedent 13.7 : App Store+iCloud passés sur un userspace iPad).
4. **FairPlay** : -42052 documenté (VERDICT §4.2.4) — ne pas falsifier le product-id ; le mix 18 n'y touche pas plus que le 16.

**Verdict Q6 : RISQUES MODÉRÉS — précédents 13.7 (activation passée, rootfs iPad sur iPhone) et 16 (activation ✅ sur A8+SEP12). Travail : re-dérivation UIK du mobileactivationd 18 + overlays Gestalt/tables (le donor J171 rend les tables natives, plus proches que le 16).**

---

## 7. Q7 — SpringBoard « format iPhone » sur écran 4,7" 750×1334

### 7.1 Ce que les 15/16/13.7 faisaient (sources)

- **n61-patcher 13.7 (rootfs J96 iPad)** : mécanisme d'overlay complet — `targets/n61_ios13.py:44` : `"ui_resource_profile": "n71"` (iPhone 6s 13.7 = ressources **@2x 4,7"**, exactement la classe d'écran du n61) ; `patches/rootfs/ui_resources.py` (PATHS : `SpringBoard.app/DefaultIconState-375w-667h~iphone.plist`, `MobileIcons` masques @2x/@3x, `TextInputUI/KBLayouts_iPhone.dat`, `ControlCenterUI/DefaultModuleSettings~iphone.plist`…) ; `patches/rootfs/phone_ui_apps.py` : déploie les apps iPhone (Phone, Health, Wallet — depuis N66 13.7), les binaires Settings, les icônes app (préférence @2x quand profile n71 — `phone_ui.py::ui_resource_items`), les wallpapers (`Library/Wallpaper/Live/iPhone`…) — avec le piège documenté : le catalogue HEIC « adaptive wallpapers » **a gelé un téléphone** → `install_wallpapers: False` sur n61 (targets/n61_ios13.py:47-49).
- **refract 16 (rootfs D21 = téléphone)** : aucun overlay nécessaire — le rootfs est déjà un iPhone (j3-review §5.7 : « wallpapers/icônes : rien à faire — le fond vient du rootfs D21 »).

### 7.2 Le mix 18 : retour au cas « rootfs iPad sur iPhone » (comme 13.7)

Le seul userspace 18 arm64 non-PAC est **iPad** → SpringBoard/UI = variantes iPad (`UIDeviceFamily` des bundles = 2 ; pas de fichiers `~iphone` dans le rootfs). Le précédent 13.7 prouve que ça boote et que l'activation/App Store passent ; l'écran 4,7" 750×1334 recevra des layout iPad (Auto Layout — moche mais fonctionnel ; le n61 13.7 vivait avec). Pour faire « propre » :

1. **Overlay @2x iPhone** : réutiliser le mécanisme ui_resources/phone_ui_apps avec un donor **iPhone 8 (D22) 16.7.16 — le dernier rootfs téléphone arm64, @2x 750×1334** (l'IPSW `iPhone_4.7_P3_16.7.16` = exactement la 4,7" ; il faut le procurer, l'iPhone_5.5 local est le Plus @3x). Les ressources 16 dans un SpringBoard 18 : plists/PNGs tolérants par nature, mais chaque fichier doit être testé (risque : assets-car de 18 qui référencent leurs propres noms).
2. **Traits UIDeviceFamily** : pilotés par MobileGestalt (deviceClass iPhone lu du DT n61ap) — les apps iPad-universelles (YouTube = universelle iPhone+iPad, critere §7) s'installent et se lancent en mode compact iPhone **si** la famille vue est iPhone. C'est cohérent avec le 13.7 (apps iPad lancées sur l'iPhone 6 en apparence compacte).
3. **À ne pas refaire** : les wallpapers HEIC adaptatifs (leçon n61 13.7) tant que le chemin de rendu n'est pas re-validé sur 18.

**Verdict Q7 : le mécanisme existe et est éprouvé (13.7 = rootfs iPad sur iPhone 4,7", SpringBoard booté, activation passée). Le mix 18 est exactement ce cas, une génération plus tard ; le work principal = re-pointer l'overlay vers un donor @2x téléphone (D22 16.7.16) et re-valider fichier par fichier.**

---

## 8. Q8 — Metal / GPU : y a-t-il un saut qui casse le driver A8 ?

### 8.1 État mesuré

- Kernel : `AGXG4P` v25 (16.6) → v30.1 (18.2.1) → **v30.4 (18.6)**, personality `AGXAcceleratorG4P_B0, IONameMatch ['gpu,t7000']` — matche le nœud gpu du DT n61. `AGXFirmwareKextG4P` même progression.
- Userspace : le mix 16 tourne **AGXMetalA8 en plateforme tvOS retunée iOS** (`rootfs/agx.py`, featureProfile → tier 1 iOS A8) et récupère `AGXGLDriver.bundle` de tvOS 16.6 (16.md « GPU/OpenGL ES »). Pour 18 : la stack userspace AGX A8 de la génération 18 vit dans le volume tvOS 18.x — **AEA-chiffré**, pas encore vérifiable en binaire.
- **Preuve d'existence la plus forte : l'Apple TV HD (A8) tourne tvOS 18.6** — son UI entière est rendue en Metal sur ce même AGXG4P v30.4 + AGXMetalA8 de la même build. Apple ne casse pas son propre matériel supporté : la génération de driver 18 fonctionne sur A8.
- Metal framework : la ligne 18 = Metal 3.x (Metal 4 arrive avec la ligne 26, inutilisée par nous). Le mix ne doit satisfaire que ce que SpringBoard 18.7 et les apps demandent ; la preuve « Apple TV HD sous 18.6 » couvre le niveau système. Apps tierces : le GPU A8 = famille `Apple2` — les apps modernes qui exigent Apple6+ (MetalFX etc.) dégraderont ou refuseront, c'est un risque app-par-app (YouTube inclut du Metal simple pour la lecture — tourne aujourd'hui sur l'Apple TV HD A8 via l'app tvOS, preuve de faisabilité).

### 8.2 Le risque concret du mix

L'ABI userspace↔kernel AGX est verrouillée par version : **il faut apparier le AGXG4P 30.4 du kernel 18.6 avec le AGXMetalA8 de tvOS 18.6** (pas celui de 16.6, pas celui de l'iPad — l'iPad 7 est A10 = AGXMetalA10/G9P). Cette stack est dans le volume tvOS 18.6 → **dépendance M0 (AEA)**. Option de repli documentée : greffer le duo AGXG4P+AGXFirmwareKext **16.6** dans le kernelcache 18.6 (machinerie transplant de refract) pour garder le couple kernel/userspace GPU 16 éprouvé — à ne tenter qu'en secours (les frameworks 18 parlent au driver 18).

**Verdict Q8 : GO — aucun saut de version Metal ne casse l'A8 (preuve : Apple TV HD sous tvOS 18.6, même kernel AGXG4P 30.4). La contrainte réelle est une dépendance pipeline : la stack userspace AGX A8 doit venir du volume tvOS 18 (AEA).**

---

## 9. Q9 — iPadOS 17.7 comme intermédiaire : verdict tranché

### 9.1 Les faits (mesurés)

- **Il n'existe pas de 17.7.10 pour l'iPad 7.** `api.ipsw.me/v4/device/iPad7,11` : la ligne 17 s'arrête à **17.7 (21H16, 16 sept 2024)** ; les 17.7.1→17.7.10 n'existent que pour les A12+ (iPhone XS/XR). La question « 17.7.10 existe aussi » est **fausse** pour l'A10.
- 17.7 : dmgs **en clair** (044-17597-018.dmg 5 148 839 764 o stockés + cryptex 044-18090-018.dmg 3 303 014 400 o déflaté) — pas d'AEA. Darwin 23.7 (kernel pairing naturel : tvOS 17.6.1 j42d 21M80, XNU-10063).
- 18.7.12 : volumes AEA (§2.2), mais kernel tvOS 18.6 = **même XNU que le kernel natif d'Apple pour ce userspace** (§3.1), et marge App Store ~1 an de plus (plancher YouTube 17.0 atteint en août 2026 ; cran suivant attendu ~2027-28 ; critere §8.6).

### 9.2 Verdict

**17.7 n'apporte RIEN de démontrable côté boot/ABI** : le chantier (SEP shims, sandbox swap, vtables, DT) est identique en nature et en volume contre XNU-10063 ou XNU-11417 — le 16→17 n'est pas « plus proche » du 16 que le 16→18 ne l'est, ce sont deux sauts de génération XNU symétriques (8796→10063 vs 8796→11417). Son seul avantage réel est **pipeline** (dmgs clairs = zéro AEA). Ses coûts : marge App Store ~1 an, et il faudra de toute façon refaire le mix 18 ensuite pour tenir le critère dans le temps.

**→ Non à un « intermédiaire 17 » obligatoire. Oui à 17.7 comme plan B si (et seulement si) le déchiffrement AEA/WKMS s'avère bloquant : c'est la seule configuration où il gagne un avantage démontrable (pipeline complet sans nouvelle dépendance, critère YouTube quand même satisfait tant que le plancher reste 17.0).**

---

## 10. Q10 — Plan d'attaque : la recette réfract-style pour le mix 18

### 10.1 Inventaire des patchs 16 — réutilisable / re-dériver / nouveau

**Réutilisables tels quels ou quasi (mécanisme inchangé) :**
- `transplant/` (noyaux de drivers portés 15/16 → 18) · profils ABI JSON (la doc 15/16 reste la méthode pour les deltas de vtables 24) · `strip_tv` (peeling des kexts tvOS sans nœud DT n61 — le kernel 18.6 a 166 kexts à trier de la même façon) · `kc_expand` (caves) · `apfs_unenc` · `rtbuddy_legacy` · `sep_endpoint/sep_support` (mécanisme endpoint SKS fixe + wake mailbox) · `legacy_sep`, `sep_verify`, `art_wait`, `sep_credential`, `sks_data` (à re-adresser, mécanismes identiques) · `usb_device`, `port_sn2400/port_audio15/port_camera/port_oscar/port_als/port_hdq/port_ipappender/port_lmbacklight/port_vibration/port_panel/port_stockholm/port_mesa/port_baseband` (drivers — les binaries donors 15.8.8/16.7.16 restent locaux) · `wlan_4345` (tvOS driver + manager 43452 + table 4345 + firmware B1 natif n61 — le hashstore 18.6 fait 37 666 o, +8 par rapport à 16.6, re-dérivation légère) · `touch_personality` (C1,N61 — validé contre le vrai noyau iphone7 en J3) · `paleinfo_runtime`/`palera1n` (JB) · rootfs : `bootstrap`, `dsc_deploy`, `lsd`, `launchd_cache`, `backboardd` (proximité — à re-vérifier contre backboardd 18), `bluetoothd`, `baseband` (Mav10), `rootful`, `tweaks`, `thermal`, `motion`, `oscar`.

**À re-dériver (adresses/signatures, méthode prouvée, fichiers déjà en main pour la plupart) :**
- `sks_contract` + `sks_rpc.S` : **les 11 fonctions sont localisées à ~0,8 mnémonique près dans 22M84/22K160 (§4.2)** — écrire le contrat 18 (adresses + STOCK + bornes), refaire `donor_map` (19H422 → 24.6), étendre les wrappers si formats bumpés.
- `sep_contract`/`sep_endpoint` : sites HOOKS/CALLS du kernel 24.6.
- `sandbox_collection`/`sandbox_builtin`/`sandbox_platform` : la collection iOS → **la prendre dans le kernel ipad7c (local, 48,5 Mo décompressé)** et la greffer dans j42d 18.6 (local) — le diff des deux blobs est un travail de session, pas une inconnue.
- `lse_emul` : site du hook EL0 dans XNU 24.6 (handle_uncategorized) + table copyio.
- `boot_volumes`/`dt.xnu22`→`xnu24` : noms de volumes `disk1sN` (déjà le schéma xnu-22 ; vérifier le `rd=` 24), rôles fstab.
- DT : base n61 native (16H88) + greffes 15/16 (j3-review §1 : chaîne DT validée de bout en bout sur le vrai DT n61 — 130 324 o) — re-générer contre xnu-24.
- `activation.py` : re-dériver les 5 sites UIK du mobileactivationd 18.7.12 (sha à ré-extraire) — dépend M0.
- `avgestalt`/`camera`/`telephony`/`jetsam` : re-pointer vers les tables du rootfs J171 (entrée native J171 — plus proche que le D21 du 16) ; re-sign dyld cache 4K à re-valider sur le format 18.
- `agx` : AGXMetalA8/AGXGLDriver **de tvOS 18.6** (AEA) — + repli 16.6 documenté.

**Nouveaux chantiers (inexistants en 16) :**
- **M0 — AEA/WKMS** : obtenir les clés des volumes `094-32804` (rootfs iPad), `094-33089` (cryptex), `043-17633` (rootfs tvOS 18.6). Pistes documentées : le header porte `wkms.url + auth-data` ; le flux de restauration officiel obtient la clé au moment de la personnalisation (TSS) ; la communauté (outils type `ipsw` de blacktop) a de l'outillage AEA mais **la clé par volume n'est pas dans l'IPSW** — il faut soit une capture lors d'une restauration d'un appareil éligible, soit la recherche WKMS. **C'est le seul point du plan sans précédent maison.** Fallback : 17.7 (clair, §9).
- Overlay UI iPhone @2x depuis D22 16.7.16 (§7).

### 10.2 Jalons (ladder, dans l'ordre)

| Jalon | Contenu | Sortie flash ? | Preuve de fin |
|---|---|---|---|
| **J3 (en cours)** | Port n61 16.7.16 (j3-pr24-fixes.diff, tests 130 OK / 14-14 n61) | ✅ SystemB/DataB | boot + tactile + Wi-Fi sur le tel — la rampe de lancement du mix 18 |
| **M0** | Résolution AEA (ou décision plan B 17.7) | ❌ | un dmg 18 monté sur le Mac |
| **M1 (faisable dès maintenant, sans tel)** | Contrats 18 : sks_contract/sep_contract 22M84 ; diff sandbox ipad7c↔j42d ; sites lse_emul ; DT xnu-24 ; strip_tv 166 kexts | ❌ | chaque contrat avec ses vérifs byte-exact à la sks_contract |
| **M2** | Build kernel 18.6 patché (SEP shims + sandbox + drivers + caves) — vérifications statiques complètes | ❌ | kernel.raw 18.6 re-signé, caches vérifiées libres |
| **M3** | Userspace : rootfs J171 (AEA) → dsc_resign 4K + patches cache (avgestalt J171→N61, telephony, jetsam, motion, gpu_compat) + trustcache apparié | ✅ System18/Data18 | checksums TrustCache↔rootfs |
| **M4** | Premier boot mix : kernel 18.6 + DT n61 + userspace 18.7.12 → SpringBoard (overlay UI après) | RAM-only puis ✅ | SpringBoard sur écran 4,7" |
| **M5** | Activation (UIK 18) → App Store → **critère : YouTube + YouTube Music installés et lancés** (software decode 480–720p attendu) | ✅ | vidéo lue, audio YTM joué |
| **M6 (bonus)** | Graft stack VXD393 (kernel déjà prêt, §5) / bump kernel 26.6.1 (Darwin 25.6 — toujours 2 lignes XNU derrière l'userspace ; la recette est la même) | ✅ | hw decode |

Sécurité inchangée : RAM-only jusqu'à M3, checklist S22 « valeur exacte à écrire vs attendue » à chaque flash, IM4M re-extrait, jamais SystemA, plan rollback restauration 12.5.8.

---

## 11. Verdict par sous-système

| Sous-système | Verdict | Base |
|---|---|---|
| Kernel A8 (existence, drivers, PAC, ARMv8.0) | **GO** | 165/166 kexts inventoriés, drivers A8 complets, 0 PAC, cpusubtype ALL (§1) |
| Pairing kernel↔userspace | **GO** (18.6 > 18.2.1) | même XNU-11417.140.69 que le kernel natif d'Apple (§3.1) |
| Userspace arm64 non-PAC | **GO** | kernel 22H390 + binaires du train (webpushd…) arm64 ALL 0 PAC ; A10 = pas de PAC hardware (§2.3) |
| SEP/SKS | **GO avec travail** — risque §6.1 du VERDICT réduit | 11/11 fonctions retrouvées recompilées (0,53–0,88), table RPC 73→82, méthode re-dérivation outillée (§4) |
| Sandbox | **GO** | méthode prouvée 16 ; les deux collections dans les kernels locaux (§3.2) |
| Pipeline volumes (AEA/WKMS) | **RISQUES ÉLEVÉS — seul obstacle réellement nouveau** | header AEA1 + wkms.sd.apple.com, aucune clé dans les manifests ; fallback 17.7 clair (§2.2, §9) |
| GPU/Metal | **GO conditionnel (dépendance M0)** | AGXG4P 30.4 kernel ; preuve Apple TV HD sous tvOS 18.6 ; stack userspace A8 = volume tvOS 18 (AEA) (§8) |
| Décodeur vidéo | **RISQUES (software decode = défaut)** — pas un blocker | VXD393 bindable mais userspace iPad sans chemin VXD, comme chez Apple sur A10 (§5) |
| RAM 1 Go / jetsam | **RISQUES** (retuning, comme 16) | recette jetsam documentée ; + surcoût LSE émulé (§3.2, §10.1) |
| Activation / App Store | **RISQUES MODÉRÉS** | précédents 13.7 (rootfs iPad sur iPhone, activation passée) et 16 ; UIK 18 à re-dériver (§6) |
| SpringBoard 4,7" sur rootfs iPad | **RISQUES MODÉRÉS** | précédent 13.7 ; mécanisme ui_resources/phone_ui_apps à re-pointer (D22 @2x) (§7) |
| Wi-Fi / BT / baseband / audio / tactile / PMU | **GO** (travail de port standard) | drivers présents 18.6 (§1.3), méthode transplant + profils ABI prouvés 15/16 |
| « Intermédiaire 17.7 » | **NO-GO comme étape obligatoire — plan B pipeline uniquement** | 17.7.10 n'existe pas pour A10 ; avantage unique = dmgs clairs (§9) |

## 12. Plan recommandé (une phrase par étape)

1. Finir J3 (boot du 16.7.16 n61) — la rampe prouve la chaîne DFU→iBoot→kernel→userspace sur ce téléphone précis.
2. Lancer **M1 en parallèle dès maintenant** (aucun tel requis, aucun risque) : contrats SKS/SEP/sandbox/lse_emul/DT sur les kernels 18.6 + ipad7c **déjà extraits sur ce Mac** — c'est la dé-risking la plus rentable du dossier.
3. Attaquer **M0 (AEA/WKMS)** avec un temps-filière : si bloqué > quelques semaines, basculer le userspace sur **17.7 (21H16, dmgs clairs)** pour valider tout le mix (critère YouTube satisfait tant que le plancher reste 17.0), et garder 18.7.12 comme cible terminale.
4. Monter le mix : **kernel tvOS 18.6 j42d + userspace iPadOS 18.7.12** (même XNU qu'Apple), recette = port 16 + contrats M1 + overlay UI D22 ; décodage vidéo accepté logiciel (480–720p), VXD en bonus.
5. Critère final inchangé : YouTube + YouTube Music installés depuis l'App Store et fonctionnels — marge ~jusqu'au prochain plancher Google (18 attendu ~2027-28).

---

### Annexe A — Artefacts produits par cette analyse (session uniquement, /tmp, supprimés)

Parsing zip par range (ziprange.py/fetch_entry.py), parseur prelink ID/IDREF (xidref.py), extraction kernels : `tvos1821_kernel.raw` (41 926 656 o), `tvos186_kernel.raw` (42 434 560 o), `ipad18712_kernel.raw` (48 562 204 o), `kc_n66.raw` (42 827 776 o), `kc_ipad177.raw` (45 301 788 o), `prelink_*.txt` (inventaires kexts), `sks_text{166,1821,186}.bin` (code SKS extrait), DT j171ap décompressé (160 616 o), BuildManifests 18.2.1/18.6/18.7.12, AppOS 22H390 monté puis démontré. **Aucune écriture ailleurs que ce fichier ; /tmp nettoyé en fin de session.**

### Annexe B — Sources

- API ipsw.me v4 (`/v4/device/AppleTV5,3`, `/v4/device/iPad7,11`, `/v4/device/iPad7,12`, type=ipsw) — 8 déc 2026.
- CDN Apple : HEAD + requêtes Range sur `AppleTV5,3_18.2.1_22K160_Restore.ipsw`, `AppleTV5,3_18.6_22M84_Restore.ipsw`, `iPad_10.2_18.7.12_22H390_Restore.ipsw`, `iPad_10.2_17.7_21H16_Restore.ipsw` (central directories, kernelcaches, manifests, DT, AppOS dmg).
- Locaux : `repos/refract` (docs/n56/16.md, patches/n56/ios16/** — sks_contract.py, sks_rpc.py/S, sandbox_*.py, lse_emul.py, activation.py, avgestalt.py, dsc_resign.py, strip_tv.py, boot_volumes.py, transplant/), `repos/refract/ipsw/` (AppleTV5,3 16.6, iPhone_5.5_P3 16.7.16, 15.8.8), `repos/refract/ipsw/cache/derived/ios16-20M73/j42d/kernel.raw`, `ios15-19H422/{n61,j96,n66}`, `repos/n61-patcher` (targets/n61_ios13.py, patches/rootfs/{ui_resources,phone_ui_apps,settings_icons}.py, patches/impl/rootfs/phone_ui.py), `images/kernelcache_16.7.16_iphone10_arm64.raw`, `outils/{scan_pac.py,lzfsedec}`, `repos/orchard/src/orchard/apple/lzss.py`, `repos/refract/tools/devicetree_parse.py`.
- Rapports internes : VERDICT-ios17.md, rapports/critere-youtube-et-versions.md, rapports/preuves-pac-ios17.md, rapports/j3-pr24-review.md.

*Mot de la fin : le mix 18 n'a pas de nouveau mur technique — il a un nouveau cadenas (AEA/WKMS) et du travail binaire déjà fait une fois. Les tueurs identifiés au round 1 tombent un à un contre des mesures : PAC (rien à émuler, tout est arm64 ALL 0 PAC), SEP (la machinerie SKS est là, recompilée), VXD (présent et bindable — c'est Apple qui ne l'utilise plus). Ce qui reste, c'est l'ingénierie.*
