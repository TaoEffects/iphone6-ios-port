# RAPPORT PACSCAN — Le mur PAC dans iOS 18.7.12 (22H390, iPad7/A10) : LA SLICE arm64 EST PROPRE

**Date :** 8 décembre 2026 · **Auteur :** session Mistral Vibe (mission mix18-PACSCAN) · **Statut : finalisé**
**Périmètre :** aucune commande contre un téléphone, aucun contact USB ; écritures dans `mix18/pacscan/` uniquement (exception : le manifeste `notes/zips-retires-manifest.md`, prévu par la mission) ; aucun IPSW complet téléchargé (range-requests uniquement) ; aucun firmware rediffusé (rapports, logs de scan et scripts ; les seuls binaires conservés sont des échantillons de preuve < 1 Mo, usage local chantier).

---

## 0. Verdict, cash

**La chaîne userspace critique d'iOS 18.7.12 pour iPad 7 (A10, ARMv8.0) est 100 % non-PAC-trap : ZÉRO instruction PAC-TRAP atteignable dans l'intégralité de la slice arm64 du dyld cache (3793 dylibs, 710 791 991 instructions), des 2856 binaires arm64 du rootfs (launchd inclus : 0 PAC), et de la slice arm64 des 15 binaires de l'AppOS.** Le cryptex SystemOS de l'iPad 7 est **100 % arm64** (63 fichiers de cache, zéro arm64e) — l'inverse exact d'iOS 17.7 dont le cache était 100 % arm64e avec 25 923 520 PAC. Le mur PAC ne commence donc **pas** dans la fenêtre 16→18 pour les slices arm64 : il reste un phénomène arm64e-only (17+, A12+).

Deux découvertes fines, sans impact A10 (prouvées instruction par instruction, §3.3) :
1. **40 `pacib` TRAP « guardés »** dans JavaScriptCore (28) et WebCore (12) : un idiome Apple de signature des pointeurs JIT (modificateur PAC `0x004a4954` = « JIT ») **protégé par un test runtime** — sur A10, le `b.eq` les saute systématiquement, ils ne s'exécutent que sur hardware PAC (A12+).
2. **26 prologues/épilogues hint PAC réels dans libwebrtc** (`pacibsp`/`autibsp`, formes HINT) : NOP-sûres sur ARMv8.0 par construction — première trace de `-mbranch-protection` partiel dans une slice arm64, inoffensive.

## 1. Ce qui a été scanné (exhaustif, périmètre mission)

| Volume | Contenu scanné | Méthode d'accès | Instructions | Matches PAC bruts |
|---|---|---|---|---|
| **Cryptex SystemOS** `094-33089-046.dmg.aea` (1,61 Go → dmg 3,96 Go) | dyld cache arm64 : **3793 dylibs extraites** (dsc_extractor Xcode, tous les 63 fichiers de cache = slice arm64 uniquement) | range-fetch → `/usr/bin/aea decrypt` (clé M0) → mount → dsc_extract → rm dmg | **710 791 991** | 4 452 |
| **Rootfs OS** `094-32804-046.dmg.aea` (5,91 Go → dmg 6,85 Go) | **2858 binaires Mach-O** dont launchd, tous les daemons/tools/libexec (2856 thin arm64 + 1 fat) | **décryptage en STREAMING depuis l'IPSW distant** (`tools/aea_stream.py`, le .aea jamais sur disque — contrainte disque, §7) → mount → scan → rm dmg | **256 225 280** (dont 254 214 144 en arm64) | 4 203 (arm64) |
| **Cryptex AppOS** `094-32850-046.dmg` (16 Mo, clair) | 15 fat binaires [arm64+arm64e] (webpushd, webbookmarksd, AuthenticationServicesAgent…) | range-fetch (ziphead) → mount → `lipo -thin` par slice → scan | 585 728 (arm64) / 618 496 (arm64e, contraste) | **0** (arm64) / 21 702 (arm64e) |
| **Kernels du mix** (M1, locaux) | 22M84 j42d (cible), 22H390 ipad7c (donneur), 22K160 | scan direct `outils/scan_pac.py` | 20 066 304 | **0** |

**Méthode de scan — identique à `rapports/preuves-pac-ios17.md` §1.2** : scan d'octets avec la table d'encodages dérivée du banc clang (`outils/pac_table.json`, 436 échantillons auto-vérifiés, méthode validée 1:1 sur `/bin/ls` arm64e 17.7), préfiltre `translate` C, segments `initprot & X` uniquement, classification hint/TRAP selon l'espace d'encodage ARM (HINT `0xd5032xxx` = NOP-sûr ARMv8.0 ; tout le reste = UNDEFINED → SIGILL sur A8/A10). **Ajout PACSCAN, indispensable sur du contenu sans PAC** : le scan d'octets voit les mots de DONNÉES des segments exécutables — chaque match a donc été **localisé par section Mach-O** (`tools/locate_matches.py`) puis **statué par désassemblage contextuel** (`otool -tV` + dump d'encodages + ré-assemblage clang de contrôle, `tools/context_matches.py`). 100 % des 4452 + 4203 matches sont ainsi qualifiés (TSV complets dans `logs/`).

---

## 2. Le dyld cache arm64 de 18.7.12 : comptage exact, dylib par dylib

### 2.1 Vue d'ensemble

```
3793 dylibs extraites du cache arm64 (cryptex SystemOS 22H390)
  3793 arm64 (cpusubtype 0 mesuré sur chaque image) · 0 arm64e
  3319 dylibs : 0 match même en brut (données comprises)
   474 dylibs : ≥1 match d'octets ; total brut 4 452 (0,00063 %)

Décomposition des 4 452 matches — par section, 100 % qualifiés :
  __TEXT,__const          3 110   (données : vtables, constantes, fixups — jamais exécutées)
  __TEXT,__gcc_except_tab   880   (tables d'exceptions C++ — données)
  __TEXT,__swift5_typeref   361   (métadonnées Swift — données)
  __TEXT,*_clp (closures)    16   (closures dyld — données)
  __TEXT,__cstring/etc.      12   (données)
  __DATA,__bss                 4   (données)
  __TEXT,__text               68   ← LA SEULE ZONE DE CODE — détail §2.2
```

### 2.2 Les 68 matches en `__text` — le cœur de la preuve

| Quoi | Combien | Où | Statut sur A10 (ARMv8.0) |
|---|---|---|---|
| `pacib x0, x1` (TRAP si exécuté) | **40** | JavaScriptCore 28, WebCore 12 | **JAMAIS EXÉCUTÉ** — idiome guardé (§3.3) : le `b.eq` les saute |
| `pacibsp` / `autibsp` (HINT) | **26** | libwebrtc (11 + 15) | **NOP-sûr** (espace HINT, règle ARM DDI 0602 — documenté preuves-pac-ios17 §1.3) |
| `autibz` = « autib1716 » `0xd50321df` (HINT) | **1** | ServiceExtensionsCore | **NOP-sûr** (espace HINT) — contexte : détection hardware + msr AMX-like, code vraisemblablement jamais appelé sur A10 |
| `ldrab` (TRAP si exécuté) | **1** | libsystem_m @0x1e146e890 | **DONNÉE, PAS UNE INSTRUCTION** : mot d'un pool de constantes IEEE 754 (0x3fa55555=1.3125, 0x3fb80000=0.0703125…) entre l'épilogue `ret` et `_tanhf` ; le compilateur référence ce pool par `ldr s0, 0x1e146e878` (preuve `preuves/extraits/libsystem_m_ldrab_constpool_0x1e146e890.bin`) |

**Bilan cache : 0 instruction PAC-TRAP atteignable.** Nuance de classification (conservatrice, à connaître) : la table du chantier classe les 4 formes `…1716` (encodages `0xd50321xx` : `paciaz/pacibz/autiaz/autibz` chez LLVM) comme TRAP alors qu'elles vivent dans l'espace HINT (le rapport 17.7 les comptait « à part — hint ») ; et elle ne compte pas `pacibz` `0xd503235f` (pas de famille) — les comptes bruts « TRAP 4421 » sont donc **surrestimés en TRAP, sous-estimés en hint** : dans un sens sûr.

### 2.3 Dylib par dylib pour les critiques (comptage brut du scanner ; la colonne « où » = localisation vérifiée des matches)

| Composant (chemin dans le cache) | Instructions | PAC bruts | Localisation des matches |
|---|---|---|---|
| `usr/lib/dyld` (le loader lui-même) | 133 937 | **0** | — |
| `usr/lib/system/libdyld.dylib` | 43 733 | **0** | — |
| `usr/lib/system/libsystem_kernel.dylib` | 56 850 | **0** | — (17.7 arm64e : 2 589 = 4,36 % — contraste total) |
| `usr/lib/system/libsystem_c.dylib` | 126 035 | **0** | — |
| `usr/lib/system/libsystem_pthread.dylib` | 16 640 | **0** | — |
| `usr/lib/system/libsystem_malloc.dylib` | 64 708 | **0** | — |
| `usr/lib/system/libdispatch.dylib` | 129 128 | **0** | — |
| `usr/lib/libobjc.A.dylib` | 67 589 | **0** | — (`_objc_msgSend` 17.7 : autda+brab+autdb ; 18.7 arm64 : rien) |
| `usr/lib/system/libxpc.dylib` / `liblaunch.dylib` | 68 664 / 208 | **0** | — |
| `usr/lib/libc++abi.dylib` | 28 672 | **0** | — |
| `System/Library/Frameworks/Foundation.framework/Foundation` | 3 060 960 | 255 | **100 % données** (`__const` 252 + `__gcc_except_tab` 3) |
| `System/Library/Frameworks/CoreFoundation.framework/CoreFoundation` | 1 420 288 | 131 | 100 % données (`__const` 128…) |
| `System/Library/PrivateFrameworks/FrontBoard.framework/FrontBoard` | 184 840 | **0** | — |
| `System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard` | 3 626 104 | 3 | 100 % données (`__gcc_except_tab` 2, `__const` 1) |
| `usr/libexec/backboardd` (rootfs, thin arm64) | 237 568 | **0** | — |
| mediaserverd : **n'existe plus en 18** (iOS 16+) — la chaîne média = `MediaPlaybackCore` (1 093 304 instr., 5 matches en `__const`), `AudioServerDriver` (124 080, 2 en `__const`), `CoreMedia` (372 872, **0**), `VideoToolbox` (932 832, 2 en `__const`), `CoreAudio` (1 611 240, 8 en `__const`/`__gcc_except_tab`) | | | |
| `System/Library/Frameworks/WebKit.framework/WebKit` | 5 403 064 | 6 | 100 % données (`__gcc_except_tab`) |
| `System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore` | 7 176 072 | 30 | **28 = pacib guardés (§3.3)**, 2 en données |
| `WebCore` + `libwebrtc` | 1,66 M + 26 k | 12 + 26 | WebCore : 12 pacib guardés ; libwebrtc : 26 hints pac-ret NOP-sûrs |
| `System/Library/Frameworks/CoreGraphics.framework/CoreGraphics` | 1 810 992 | 47 | 100 % données (`__const`) |
| `usr/lib/libMobileGestalt.dylib` | 133 608 | 3 | 100 % données |
| `usr/lib/libmis.dylib` / `libsqlite3.dylib` | 47 856 / 386 118 | **0** / 1 (données) | — |
| `AppleMediaServices` (YouTube/AMS) | 2 010 904 | 41 | 100 % données |

TSV complet des 3793 : `logs/scan_cache_18_7_12_arm64.tsv` ; détail des 4452 matches : `logs/matches_detail_18_7_12.tsv` (+ contexte `logs/matches_context_18_7_12.tsv`).

---

## 3. Les découvertes fines

### 3.1 L'idiome « PAC-if-available » de JSC/WebCore (40 sites, jamais exécuté sur A10)

Mot-à-mot vérifié (dump brut + otool + ré-assemblage clang identique) à `0x198f9032c` (JSC), `0x195f5f6f0` (WebCore), etc. :

```
movz x1, #0x4954 ; movk x1, #0x4a, lsl #16   → x1 = 0x004a4954 = "JIT" (modificateur PAC)
mov  x30, x1
pacibz                 (0xd503235f — HINT : NOP sur ARMv8.0 ; SIGNE x30 sur hardware PAC)
cmp  x30, x1           ← si le hint a été un NOP : x30 == x1 → ÉGAL
b.eq +8                ← PRIS sur A10 → saute le pacib
pacib x0, x1           ← [TRAP sur ARMv8.0] — exécuté UNIQUEMENT sur hardware PAC
bl   <signing routine commune 0x19ae09cd4>
```

C'est la signature **runtime-guarded** des pointeurs JIT de WebKit (JIT-CFI) : Apple a compilé ces 40 sites pour les deux mondes. **Sur A10 : `pacibz`=NOP → `cmp` égal → branche prise → le `pacib` n'est jamais atteint.** Preuves : `preuves/extraits/jsc_jit_pacib_guard_0x198f9032c.bin`, `webcore_jit_pacib_guard_0x195f5f6f0.bin` (128 o, vmaddr±). Les 40/40 vérifiés par script (les 3 mots précédant chaque `pacib` sont exactement `0xaa0103fe, 0xd503235f, 0xeb0103df` et le `b.eq 0x54000040` cible l'instruction d'après).

### 3.2 Les prologues/épilogues hint de libwebrtc (26, NOP-sûrs)

Exemple vérifié `0x20b6aef28` : `ldp x29, x30, [sp], #0x80 ; autibsp ; ret` (fin de fonction, avant `_sha256_block_data_order_hw`). `pacibsp`/`autibsp` = espace HINT → NOP sur ARMv8.0 (même mécanisme que le patch GMP cité par preuves-pac-ios17 §1.3). Apple émet donc du `pac-ret` à formes SÛRES dans la slice arm64 — nouveau vs 16.7.16, sans danger A10.

### 3.3 Anomalies documentées, hors PAC, sans impact chaîne critique

- **ServiceExtensionsCore** @0x24af1842c : le match (`autibz`, hint-sûr) vit dans une séquence de détection hardware incluant `msr S3_4_C15_C2_7` (registre IMPDEF, AMX-like) et un `ldr` depuis une adresse IO virtuelle — code vraisemblablement réservé aux SoC récents ; le msr serait un trap non-PAC **si** la fonction était appelée sur A10, ce que rien n'indique (framework de service extension, non critique boot/YouTube). À surveiller par M3 par prudence.
- Les formes « 1716 » de la table du chantier (`pacia1716` base `0xd503211f`, etc.) sont les hints `paciaz/pacibz/autiaz/autibz` de LLVM — espace HINT, NOP-sûrs ; la table les classe TRAP (conservateur, cf. §2.2).

---

## 4. Rootfs + AppOS : comptages et verdict

### 4.1 Rootfs (streaming AEA, §7)

- **2858 binaires Mach-O** : 2856 thin **arm64** (cpusubtype 0) + 1 fat (`usr/lib/swift/libswiftCreateML.dylib`, §5).
- **launchd (`sbin/launchd`, thin arm64, 560 752 o, sha256 856540621959abb7db19ca6125381a371ba6286acbb1435173beb99916786f17) : 0 PAC / 110 592 instructions** — la première pièce du boot est nette.
- 4 203 matches bruts sur les 2856 arm64 (181 binaires concernés ; top : BlueTool 2 384 = firmwares BT embarqués, lskdd 432, fairplayd.A2 296, adid 96 — tous des binaires riches en tables cryptographiques) : **100 % en sections de DONNÉES** — `__const` 3 805, `__gcc_except_tab` 264, `__swift5_typref` 127, `__bss` 2, load-commands (segment-sans-section) 4, `__dof_magmalloc` 1. **ZÉRO en `__text`.** Le rootfs est donc structurellement plus propre que le cache (pas même de pattern guardé).
- Kernels du mix (rappel, bonus chaîne boot) : 22M84/22H390/22K160 = **0 PAC / 20 066 304 instructions**.

### 4.2 AppOS (clair, re-vérifié)

15 fat binaires `[arm64 + arm64e]` : **slice arm64 = 0 PAC / 585 728 instructions** (webpushd, webbookmarksd, AuthenticationServicesAgent, safarifetcherd, webinspectord, passwordbreachd, etc. — confirme M1). Les slices arm64e des mêmes binaires (non chargées par l'A10) portent 21 702 PAC — le contraste prouve que la signature PAC est bien un attribut de slice, pas du code source.

---

## 5. Ce qui reste arm64e-only dans 18.7.12 — et est-ce que ça nous touche ?

| Artefact | Statut | Impact chaîne boot + YouTube |
|---|---|---|
| `usr/lib/swift/libswiftCreateML.dylib` (rootfs) | **LE SEUL arm64e-only userspace** : fat [x86_64 + arm64e + arm64e.x1 (subtype 12)] — **aucune slice arm64** | **NUL** : dylib de compat dev (CreateML macOS/Catalyst) ; l'API réelle pour l'appareil est `CreateML.framework` **arm64 dans le cache** (512 824 instr., 0 PAC). Si un process de l'appareil la référençait, il crasherait au chargement — or 18.7.13 tourne en production sur iPad 7 : aucun processus de la chaîne ne la charge. |
| Slices arm64e des 15 fat de l'AppOS | Présentes mais **non chargées** par l'A10 (le loader sélectionne la slice arm64) | NUL |
| Cryptex SystemOS | **100 % arm64** (63 fichiers de cache, aucun arm64e) — le cache arm64e des A12+ vit dans leurs IPSW à eux | NUL |
| Kernelcaches (22M84, 22H390, 22K160) | arm64 non-PAC, **0 PAC** (M1 + ce scan) | NUL |
| iBoot/SecureROM/firmware | Non-userspace (hors périmètre), propres au SoC t8010 dans l'IPSW | NUL |

**Réponse : OUI — tout ce dont le boot (launchd → daemons → FrontBoard/SpringBoard) et le critère YouTube (WebKit + JSC + MediaPlaybackCore + VideoToolbox + CoreAudio + AMS/WebKit streaming) ont besoin est couvert par la slice arm64, avec zéro PAC-TRAP.** Le seul arm64e-only (libswiftCreateML) est hors chaîne.

---

## 6. Comparaison 16 → 17 → 18 : où commence le mur pour les slices arm64 ?

| Système (device) | Slice cache | PAC réelles dans le flux | Verdict A8/A10 |
|---|---|---|---|
| **16.7.16** (iPhone 8 Plus, A11) | 100 % arm64 (44 fichiers) | **0** (kernel : 0/7 704 576 désassemblées ; libsystem_kernel : 0/55 294) — preuves-pac-ios17 §5.1 | tourne (port refract) |
| **17.7** (iPhone XR, A12) | **100 % arm64e** (58 fichiers, zéro arm64) | **25 923 520** (3,94 % du code ; 2,80 % TRAP) dans 3413 dylibs — `_write`=`pacibsp`+`retab`, `objc_msgSend`=`autda`+`brab` | mur total (SIGILL premier appel) |
| **18.7.12 slice arm64** (iPad 7, A10) | **100 % arm64** (63 fichiers) | **0 TRAP atteignable** : 4452 matches bruts = 4384 données + 40 `pacib` guardés par test runtime + 27 hints + 1 pool de constantes | **PROPRE** — mais premières traces PAC-optionnelles (idiome JIT guardé JSC/WebCore, hints pac-ret libwebrtc) |

**Conclusion : le mur PAC est resté un phénomène arm64e-only.** Dans la fenêtre 16→18, la slice arm64 a gagné des *empreintes* PAC (40 sites guardés + 26 hints dans tout le système) mais aucune instruction TRAP inconditionnelle : Apple compile toujours la slice arm64 pour ARMv8.0 et la garde exécutable sur A8–A10. La nuance stratégique pour le mix FrankeniOS 18 : ces 66 sites PAC-optionnels sont la preuve qu'Apple utilise désormais le même binaire pour tester le PAC au runtime — ils sont NOP-sûrs par construction, mais tout greffage futur d'outils (NOP-er, traducteur) devra les connaître (§3.1/3.2 documentés à cet effet).

---

## 7. Hygiène disque (séquence imposée, exécutée)

```
AVANT : 11,8 Go libres (4,2 Go + détach du dmg 098 monté : le fichier était encore
        attaché par le port 16 — hdiutil detach → 8 Go)
- 098-68727-067.dmg (4,5 Go) supprimé : sha1 0fe29e05c4b74fdad4d20968a3795ea38ff1daae,
  4 785 060 992 o, mesurés AVANT le rm — manifeste à jour (096 retiré par le propriétaire)
- cryptex : fetch .aea (1,61 Go, 12 requêtes range 128 Mo) → aea decrypt (3,96 Go) →
  rm .aea → attach → dsc_extract (4,2 Go — point haut, géré) → detach → rm dmg
- AppOS : 16 Mo
- rootfs : la séquence standard (pic 5,91 + 6,85 = 12,76 Go) DÉPASSAIT l'espace dispo
  (~0,96 Go manquants à 11,8 Go) → STREAMING développé et prouvé (§8), pic = 6,85 Go
APRÈS : 11 Go libres ; conservé : rapports + logs 2,9 Mo + tools 56 Ko + preuves 848 Ko
```

df vérifié avant/après chaque opération > 500 Mo ; jamais descendu sous 1 Go ; aucun processus persistant ; tous les montages détachés.

## 8. Commandes rejouables exactes (mutualisation M3)

```sh
BASE=~/Documents/iphone6-chantier/mix18
URL="https://updates.cdn-apple.com/2026WinterFCS/97c69315-c496-45a3-9112-dca545d5188f/iPad_10.2_18.7.12_22H390_Restore.ipsw"
# clés : $BASE/m0/data/KEYS.json (mécanisme M0 §3 : HPKE + PEM public wkms)

# — Cryptex SystemOS (séquence standard, pic disque 5,57 Go) :
python3 $BASE/pacscan/tools/rfetch.py "$URL" "094-33089-046.dmg.aea" cryptex.dmg.aea --chunk-mb 128
/usr/bin/aea decrypt -i cryptex.dmg.aea -o cryptex.dmg -key-value 'base64:jVV+iWETXrpQAqnhhSe42SMdqYHZd5HPLWRqL5475bA='
rm cryptex.dmg.aea && hdiutil attach -readonly -nobrowse cryptex.dmg
~/Documents/iphone6-chantier/outils/dsc_extract \
  "/Volumes/CrystalUpdate22H390.J171J172SystemCryptex/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64" dylibs/
#   → 3793 images, résultat = 0 ; PUIS rm du dmg (re-dérivation complète = ce bloc)
python3 $BASE/pacscan/tools/scan_dylib_dir.py dylibs/ scan.tsv --json scan.json
python3 $BASE/pacscan/tools/locate_matches.py scan.tsv dylibs/ matches.tsv      # section de chaque match

# — Rootfs (STREAMING : le .aea n'est JAMAIS intégral sur disque ; pic 6,85 Go) :
#   tools/aea_stream.py — généralisation de m0/tools/aea_decrypt_head.py (même
#   dérivation HKDF/HMAC, portage blacktop m0/ref/ipsw-aea/decrypt.go §walkSegments).
#   PROUVÉ : RecoveryOS 18.6 re-décrypté par streaming == /usr/bin/aea octet par
#   octet (158 458 447 o) ; rootfs : 26 clusters, ~6 700 segments, chaque HMAC
#   cluster/segment + sha256 segment vérifiés ; FileSize final exact.
$BASE/m0/.venv/bin/python3 $BASE/pacscan/tools/aea_stream.py "$URL" "094-32804-046.dmg.aea" \
  "ocegAS0LivP+9VoVsmMT7qMZQgZSBSdnv6fz0bfKXg8=" rootfs.dmg
hdiutil attach -readonly -nobrowse rootfs.dmg
python3 $BASE/pacscan/tools/scan_rootfs_binaries.py /Volumes/CrystalUpdate22H390.J171J172OS rootfs.tsv --json rootfs.json
python3 $BASE/pacscan/tools/locate_matches.py <(awk -F'\t' 'NR>1&&$1=="arm64"&&$5>0{print $1"\t"$4"\t"$5"\t"$6"\t"$7"\t"$8}' rootfs.tsv) \
  /Volumes/CrystalUpdate22H390.J171J172OS rootfs_matches.tsv

# — AppOS (clair) :
(cd $BASE/m0/tools && python3 ziphead.py "$URL" extract "094-32850-046.dmg" appos.bin)  # method 8, deflate
hdiutil attach -readonly -nobrowse appos.bin.plain   # 15 fat → lipo -thin arm64 → scan_dylib_dir

# — Kernels (M1, locaux) : python3 outils/scan_pac.py $BASE/kernels/*.raw
```

Artefacts livrés : `tools/` (rfetch.py, aea_stream.py, scan_dylib_dir.py, scan_rootfs_binaries.py, locate_matches.py, context_matches.py), `logs/` (TSV/JSON complets : cache 3793 lignes, détail 4452 ; rootfs 2858 lignes, détail 4203 ; AppOS ; contextes), `preuves/` (launchd 18.7.12 arm64, libsystem_m.dylib, ServiceExtensionsCore, 5 extraits binaires de 128 o autour des sites analysés).

## 9. Sources
- Local : `rapports/preuves-pac-ios17.md` (méthode scan + table, comptages 16.7.16/17.7) ; `mix18/m0/RAPPORT-M0.md` (AEA, clés, §8.3 option 3 = le streaming réalisé ici) ; `mix18/m0/data/KEYS.json` ; `mix18/RAPPORT-M1.md` (kernels du mix) ; `outils/` (scan_pac.py, pac_table.json, dsc_extract, lzfsedec).
- Firmware : IPSW `iPad_10.2_18.7.12_22H390_Restore.ipsw` (API api.ipsw.me, cf `m0/logs/api_ipad711.json`) — range-requests CDN Apple.
- ARM : DDI 0602 (espace HINT : encodages non alloués = NOP), FEAT_PAuth Armv8.3 (cf. preuves-pac-ios17 §1.3, sources citées).

---

### Résumé (10 lignes)

1. Le cryptex SystemOS de l'iPadOS 18.7.12 (iPad 7, A10) est **100 % arm64** : 63 fichiers de cache, zéro arm64e — 3793 dylibs extraites et scannées (710 791 991 instructions), toutes cpusubtype arm64.
2. **Zéro instruction PAC-TRAP atteignable dans tout le cache** : les 4452 matches d'octets = 4384 en sections de données + 68 en `__text` (40 `pacib` **guardés par test runtime**, 27 hints NOP-sûrs, 1 mot de pool de constantes) — chaque match qualifié section par section, 100 %, avec désassemblage contextuel.
3. Les 40 `pacib` (JSC 28 + WebCore 12) sont l'idiome JIT-CFI d'Apple : `pacibz`(hint NOP sur A10) → `cmp` → `b.eq` **saute le `pacib`** — signature du modificateur « JIT » uniquement sur hardware PAC. Jamais exécutés sur A10, prouvé mot à mot.
4. libwebrtc porte 26 prologues/épilogues `pacibsp`/`autibsp` réels (hints, NOP-sûrs) — première trace de pac-ret dans une slice arm64, inoffensive.
5. Rootfs décrypté **en streaming** (développement nouveau : `aea_stream.py`, .aea jamais sur disque, prouvé octet-par-octet contre `/usr/bin/aea` sur le RecoveryOS 18.6) : 2856 binaires thin arm64 — **launchd : 0 PAC/110 592 instructions** ; les 4203 matches bruts = 100 % données, zéro en `__text`.
6. AppOS re-vérifié : slice arm64 des 15 binaires = **0 PAC/585 728** ; kernels du mix (22M84, 22H390, 22K160) = **0 PAC/20 066 304**.
7. **Le seul arm64e-only userspace de 18.7.12 est `usr/lib/swift/libswiftCreateML.dylib`** (fat x86_64+arm64e+arm64e.x1, aucune slice arm64) — dylib de compat dev, hors chaîne boot/YouTube (CreateML.framework réel est arm64 dans le cache, 0 PAC).
8. Comparaison : 16.7.16 arm64 = 0 PAC ; 17.7 arm64e = 25 923 520 PAC (2,80 % TRAP) ; 18.7.12 arm64 = 0 TRAP atteignable — **le mur PAC reste arm64e-only : il ne commence pas dans la fenêtre 16→18 pour les slices arm64**.
9. Le verdict pour le mix FrankeniOS 18 (kernel tvOS 18.6 + userspace iPadOS 18.7.12 sur A8) : **la chaîne userspace critique est PAC-propre au niveau instruction** — le mur PAC historique est levé pour ce mix ; les 66 sites PAC-optionnels (40 guardés + 26 hints) sont documentés pour tout futur outil de patch.
10. Hygiène : 098 (sha1 `0fe29e05…`, 4 785 060 992 o) retiré et manifesté (096 par le propriétaire) ; pic disque maîtrisé (~4,2 Go point haut extraction, jamais < 1 Go libre) ; 11 Go libres en fin de mission ; aucun binaire firmware conservé hors échantillons de preuve < 1 Mo.
