# Preuve au niveau instruction du mur PAC/arm64e — iOS 17 sur Apple A8

**Mission :** prouver expérimentalement (pas à la vibes) que tout iOS 17 est compilé arm64e avec instructions PAC, que chaque instruction PAC non-hint = exception *undefined instruction* (SIGILL) sur un A8 (ARMv8.0, sans FEAT_PAuth), et quantifier le coût d'une émulation par trap.
**Date :** décembre 2026. **Machine :** Mac Apple M5 (macOS 27.3, Xcode 27.2). **Aucune commande n'a touché un téléphone.** Aucun firmware Apple n'est rediffusé — tout a été téléchargé depuis les serveurs Apple (`updates.cdn-apple.com`) pour analyse locale, puis supprimé.

---

## 1. Méthodo

### 1.1 Sources firmware
- URL obtenues via l'API publique `https://api.ipsw.me/v4/device/<ident>/type=ipsw` :
  - **iOS 17.7 (21H16), iPhone11,8 (iPhone XR, A12)** — SHA1 vérifié après téléchargement : `bfce3e23581ea6559e607fb2595d890667122162` ✓
  - **iOS 16.7.16 (20H392), iPhone10,2 (iPhone 8 Plus, D21, A11)** — SHA1 : `4df8ecb5b3db4c0d64ab3c910657ab5520fb9379` ✓ (contraste, le donor exact utilisé par refract)
- IPSW = zip. Contenus extraits sélectivement (`unzip`), montés `hdiutil attach -nobrowse -readonly`, tout supprimé à la fin (df avant/après en §9).

### 1.2 Outils
- **Désassembleurs :** `otool` (otool-classic) et `llvm-objdump` de Xcode 27.2 — désassemblent l'arm64e nativement.
- **Extraction dylibs du cache dyld :** le `dsc_extractor` d'Xcode est un **MH_BUNDLE non exécutable** (`/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/usr/lib/dsc_extractor.bundle`, projet dyld-27104, gère les sous-caches). Hôte C minimal écrit pour l'appeler (`outils/dsc_extract.c`) : `dlopen(bundle)` + `dyld_shared_cache_extract_dylibs_progress(cache, outdir, progress)`. 3413 images extraites du cache iOS 17.7, succès (`résultat = 0`).
- **Kernel :** `kernelcache.release.iphone11b` = conteneur **IM4P non chiffré** (description `KernelManagement_host-423.100.5`), payload **bvx2/LZFSE** à l'offset 0x39 (longueur DER exacte `0x0108378C`). Conforme à la documentation publique (malus-security/kextractor : « kernelcache non chiffré depuis iOS 10 ; compression LZSS jusqu'à iOS 14, LZFSE ensuite »). Décompression via `libcompression` d'Apple (`outils/lzfsedec.c`, `COMPRESSION_LZFSE`) → 53 411 840 octets de Mach-O. Le kernelcache iOS 17 est un **FILESET** : l'entrée `com.apple.kernel` (LC_FILESET_ENTRY `0x80000035`, 222 entrées kexts) a été extraite en relocalisant les fileoffs de segments/sections (script inline, technique standard).
- **Comptage PAC :** double méthode, croisée :
  1. **Désassemblage complet** (otool/llvm-objdump) + comptage des mnémoniques ;
  2. **Scan d'octets** (`outils/scan_pac.py`) : table d'encodages **dérivée automatiquement** d'un banc d'assemblage `clang -arch arm64e` de **436 variantes** de toutes les familles PAC (registres pairs/impairs/x30/sp, imm9 pleine échelle — fichier `outils/fam3.s`), dumpée par `llvm-objdump`, masques calculés par XOR-AND, **auto-vérifiée** (chaque échantillon re-matche sa famille). Le scanner parse le Mach-O (fat ou thin), scanne les segments exécutables (`initprot & X`, 4 octets alignés), avec préfiltre `bytes.translate` (vitesse C).
  - **Validation 1:1** : sur la slice arm64e de `/bin/ls`, scan = désassemblage = **173 PAC** (braa 84, pacibsp 35, paciza 23, retab 20, autibsp 9, braaz 1, blraaz 1). Sur le kernel iOS 17.7 : désassemblage 71 171 PAC vs scan 71 889 (le scan couvre aussi `__PPLTEXT`/`__hib_text`) — écart < 1 %.
  - Bug rencontré et corrigé en cours de route (documenté pour honnêteté) : première table n'échantillonnait que x0/x30/sp → le bit 0 des champs Rd restait « fixe » dans les masques → registres impairs ratés (ex. `xpaci x11` = `0xdac143eb`). Détecté par écart scan/otool, corrigé par le banc complet, revalidé.

### 1.3 Classification hint vs trap (fondement ARM, sourcé)
- Les formes `paciasp/pacibsp/autiasp/autibsp/xpaclri` (+ alias compacts `pacia1716/pacib1716/autia1716/autib1716`) sont encodées dans l'**espace HINT** (`0xd50320xx`–`0xd50323xx`, masque `(w & 0xFFFF001F) == 0xD503001F`). Règle ARM : « Some encodings described here are not allocated in this revision of the architecture, and behave as NOP » — ARM DDI 0602 (A64 ISA, instruction HINT). Corroboré par GMP (le patch aarch64 PAC+BTI de GMP choisit délibérément les formes hint « that can safely be NOP'd on older hardware ») et gVisor PR #14856 (glibc signe l'adresse de retour avec PACIASP/AUTIASP). **Sur A8 : ces 9 formes s'exécutent comme NOP. Pas de crash.**
- **Tout le reste** — `pacia/pacib/pacda/pacdb/autia/autib/autda/autdb` (formes à registres), `paciza/pacizb/pacdza/pacdzb/autiza/autizb/autdza/autdzb`, `retaa/retab`, `braa/braaz/blraa/blraaz`, `ldraa/ldrab`, `xpaci/xpacd`, `pacga`, `eretaa/eretab` — est **UNDEFINED sur ARMv8.0** (FEAT_PAuth introduit en Armv8.3, cf. ARM « The Armv8.3 architecture extension ») : sur A8 → **exception instruction indéfinie** → SIGILL en userspace, panic en kernel. Encodages réels dérivés clang (extrait, table complète dans `outils/pac_table.json`) :

```
pacibsp  d503237f  [hint]     paciasp  d503233f  [hint]     autiasp  d50323bf  [hint]
autibsp  d50323ff  [hint]     xpaclri  d50320ff  [hint]     pacia1716 d503211f [hint]
retab    d65f0fff  [TRAP]     retaa    d65f0bff  [TRAP]    braaz xN  d61f081f|n<<5 [TRAP]
blraaz xN d63f081f|n<<5 [TRAP]  braa xN,xM  d71f0800|n<<5|m [TRAP]
blraa xN,xM d73f0800|n<<5|m [TRAP]
pacia xN,xM  dac10000|n<<5|m [TRAP]   pacib dac10400…  autia dac11000…  autib dac11400…
pacda dac10800… autda dac11800…  paciza xRd dac123e0|rd [TRAP]  xpaci xRd dac143e0|rd [TRAP]
ldraa f8200400… [TRAP]  ldrab f8a00400… [TRAP]  pacga 9ac23000… [TRAP]
eretab d69f0fff [TRAP]  eretaa d69f0bff [TRAP]
```

---

## 2. PREUVE n°1 — Dans l'IPSW iOS 17, il n'existe AUCUNE slice arm64 : uniquement arm64e

Le dyld shared cache d'iOS 17 vit dans le **cryptex OS** (`044-18189-018.dmg`, monté) : `/System/Library/Caches/com.apple.dyld/`.

```
$ ls /Volumes/cxos/System/Library/Caches/com.apple.dyld/ | wc -l
      58
$ ls … | grep -c arm64e
58
$ ls … | grep -v arm64e
(AUCUN — 100% arm64e)
$ file …/dyld_shared_cache_arm64e
…: Dyld shared cache version 1 arm64e
```
Cache DriverKit : `System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e` (+ .symbols) — arm64e aussi. **58 fichiers, 58 arm64e, zéro `dyld_shared_cache_arm64`.** Le rootfs iOS 17 n'en contient pas non plus (le cache vit entièrement dans le cryptex depuis iOS 16).

Parallèle local : ce Mac (Apple Silicon) a exactement la même structure — `/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/` : **84 fichiers, tous `dyld_shared_cache_arm64e*`, aucun non-arm64e.**

**Conséquence stratégique : il n'existe aucun « donor » arm64 pour iOS 17.** Aucun appareil supporté par iOS 17 n'est compilé sans arm64e (iOS 17 exige A12+). L'astuce refract — reconstruire à partir d'un firmware donor même-génération — est **structurellement impossible** pour iOS 17.

---

## 3. PREUVE n°2 — Les dylibs du cache contiennent des instructions PAC réelles (listings exacts)

`libsystem_kernel.dylib` (extraite du cache iOS 17.7) : `Mach-O 64-bit dynamically linked shared library arm64e` (subtype E USR00).

### 3.1 `_write` — un syscall ordinaire (libsystem_kernel.dylib)
```
00000001d0eb1d14 <_write>:
1d0eb1d14: d2800090    mov  x16, #0x4              ; write = 4
1d0eb1d18: d4001001    svc  #0x80
1d0eb1d1c: 54000103    b.lo 0x1d0eb1d3c <_write+0x28>
1d0eb1d20: d503237f    pacibsp                     ← signature du LR (clé B)
1d0eb1d24: a9bf7bfd    stp  x29, x30, [sp, #-0x10]!
1d0eb1d28: 910003fd    mov  x29, sp
1d0eb1d2c: 9400058c    bl   0x1d0eb335c <_cerror>
1d0eb1d30: 910003bf    mov  sp, x29
1d0eb1d34: a8c17bfd    ldp  x29, x30, [sp], #0x10
1d0eb1d38: d65f0fff    retab                       ← retour authentifié [TRAP sur A8]
1d0eb1d3c: d65f03c0    ret
```
Prologue type ailleurs dans la même dylib :
```
1d0ead12c: d503237f    pacibsp
1d0ead130: a9bf7bfd    stp  x29, x30, [sp, #-0x10]!
…
00000001d0ead170 <_os_packet_trace_event>:
1d0ead170: d503237f    pacibsp
1d0ead174: a9be4ff4    stp  x20, x19, [sp, #-0x20]!
```

### 3.2 `_objc_msgSend` — la fonction la plus exécutée d'iOS (libobjc.A.dylib, arm64e)
```
00000001800ebc00 <_objc_msgSend>:
1800ebc00: f100001f    cmp   x0, #0x0
1800ebc08: f940000e    ldr   x14, [x0]                       ; isa
1800ebc0c: 927dcdd0    and   x16, x14, #0x7ffffffffffff8
1800ebc14: f2ed5c2a    movk  x10, #0x6ae1, lsl #48            ; discriminant de signature
1800ebc18: dac11950    autda x16, x10                         ← AUTH classe, clé D/A [TRAP]
1800ebc20: f9400a0b    ldr   x11, [x16, #0x10]
1800ebc28: 9240bd6a    and   x10, x11, #0xffffffffffff
1800ebc38: a8ff25b1    ldp   x17, x9, [x13], #-0x10           ; bucket du cache de méthodes
1800ebc44: ca01014a    eor   x10, x10, x1
1800ebc48: ca10014a    eor   x10, x10, x16
1800ebc4c: d71f0e2a    brab  x17, x10                          ← SAUT authentifié vers l'IMP [TRAP]
1800ebc84: dac11e0a    autdb x10, x16                          ← AUTH bucket, clé D/B [TRAP]
```
Et la **signature** d'IMP avant stockage dans le cache de méthodes (`method_t::imp`) :
```
1800efe70: d503211f    pacia1716      [hint-sûr]
1800f6874: dac10110    pacia x16, x8   ; signe l'IMP avec un discriminant
1800f6880: a902a3f0    stp  x16, x8, [sp, #0x28]  ; … puis le STOCKE signé en mémoire
```
→ un simple NOP des instructions PAC **ne suffit pas** : des pointeurs **signés** restent en mémoire (voir §7, limites du NOP).

### 3.3 CoreFoundation (framework, arm64e)
```
1881cea2c: d503237f    pacibsp
1881cea30: a9bf7bfd    stp  x29, x30, [sp, #-0x10]!
1881cea34: 910003fd    mov  x29, sp
1881cea38: 94f6e8d2    bl   … <_objc_msgSend$yearForWeekOfYear>
…
1881cea48:            (épilogue) … retab
```
Comptage : 16 277 PAC / 1 357 824 instructions = **1,20 %**.

**Sur A8 : le premier `retab`/`brab`/`autda`/`blraa` exécuté = SIGILL. Le crash arrive au premier appel de fonction non-triviale.** (Nuance honnête : les 9 formes hint ne crashent pas — mais §4 montre que les formes TRAP sont majoritaires partout.)

---

## 4. PREUVE n°3 — Le kernel iOS 17 lui-même est arm64e et truffé de PAC

```
$ file kernelcache.iphone11b.raw
Mach-O 64-bit arm64e        (header : MH_MAGIC_64, cputype ARM64, cpusubtype E, filetype FILESET)
```
Extraction de l'entrée `com.apple.kernel` (222 entrées LC_FILESET_ENTRY dans le KC ; kernel = 0x8000). Segment `__TEXT_EXEC` : 7 741 704 octets de code XNU.

### 3 listings réels (adresses du kernel, `otool -V -s __TEXT_EXEC __text`) :
```
; — prologue/épilogue standard XNU —
fffffff007ca4ed8  retab                     ← épilogue précédent
fffffff007ca4edc  pacibsp                   ← prologue suivant
fffffff007ca4ee0  stp  x29, x30, [sp, #-0x10]!
…
fffffff007ca4f30  retab

; — appel indirect authentifié (style vtable) —
fffffff007ca4a98  add  x9, x9, #0x298
fffffff007ca4aa0  ldr  x10, [x9]
fffffff007ca4aa4  blraa x10, x9             ← [TRAP sur A8]
…
fffffff007ca4a7c  blraa x10, x9             ; sous interruption pilotée (msr DAIF autour)

; — auth de pointeur de DONNÉES + strip (XNU kalloc/vtable) —
fffffff007ca3040  movk  x3, #0x6d42, lsl #48
fffffff007ca3044  autda x2, x3              ← [TRAP]
fffffff007ca304c  xpacd x3                  ← [TRAP]
```

### Comptage kernel (double méthode, croisée) :
| Méthode | Instructions | PAC total | % | formes hint | formes TRAP |
|---|---|---|---|---|---|
| Désassemblage otool (`__TEXT_EXEC,__text`) | 1 931 210 | **71 171** | **3,685 %** | 16 952 (0,88 %) | **54 219 (2,81 %)** |
| Scan d'octets (tous segments exécutables, + `__PPLTEXT`, `__hib_text`) | 1 978 093 | **71 889** | **3,634 %** | 17 203 | **54 686 (2,77 %)** |

Détail (désassemblage) : `pacibsp` 13 737 · `blraa` 15 462 · `autda` 15 518 · `retab` 12 554 · `xpacd` 4 156 · `autibsp` 3 212 · `pacda` 2 149 · `pacia` 1 981 · `xpaci` 1 312 · `braa` 689 · `paciza` 213 · `autia` 137 · `pacga`/`autiza`/`autib`/`autdb`/`pacdb`/`blraaz`/`braaz`/`retaa`/`paciasp` : 1–15 chacun.

Bonus (scan du fichier conservé `kernelcache_17.7_iphone11b_arm64e.raw`, kernel **+ 221 kexts**, tous segments exécutables confondus) : **561 245 PAC / 8 712 192 instructions = 6,44 %** (TRAP 5,31 %) — les kexts, riches en vtables C++ signées, sont encore plus chargés que le noyau lui-même.

**Le kernel iOS 17 ne peut même pas s'amorcer sur A8** : la moindre fonction non-feuille exécutée par XNU touche un `pacibsp`/`retab`, et les formes TRAP (2,8 % du code) sont inévitables dès les premiers appels. Note : `__PPLTEXT` (Page Protection Layer) est également présent et arm64e.

---

## 5. Contraste arm64 SANS PAC (même époque, même fournisseur)

### 5.1 Le miroir parfait : iOS 16.7.16 iPhone 8 Plus (D21, A11) — le donor de refract
```
$ ls /Volumes/d21root/System/Library/Caches/com.apple.dyld/ | wc -l      (rootfs 087-86588-047.dmg)
      44
$ ls … | grep -c arm64      → 44
$ ls … | grep -c arm64e     → 0
$ file …/dyld_shared_cache_arm64
Dyld shared cache version 1 arm64
```
| IPSW | Appareil/SoC | Fichiers cache dyld | Slice |
|---|---|---|---|
| iOS 17.7 (XR) | A12 | 58 | **58 arm64e, 0 arm64** |
| iOS 16.7.16 (8 Plus) | A11 | 44 | **44 arm64, 0 arm64e** |

Kernel D21 (`kernelcache.release.iphone10`, IM4P+bvx2 non chiffré, décompressé : 51 019 804 octets) :
```
$ file kernelcache.iphone10.raw
Mach-O 64-bit executable arm64   (cpusubtype ALL = compatible ARMv8.0)
$ scan_pac.py kernelcache.iphone10.raw
  Mots scannés : 7 704 576 — Instructions PAC : 0 (0,000 %)
$ otool -V -s __TEXT_EXEC __text | grep -cE 'pacibsp|retab|pacia|aut…|blraa|ldraa|xpaci…'
0        (sur 1 701 155 lignes désassemblées)
```
Prologue kernel D21 — **aucun PAC** :
```
fffffff0071b8d00  stp  x29, x30, [sp, #-0x10]!
fffffff0071b8d04  mov  x29, sp
```
Et `_write` D21, à comparer avec §3.1 (même fonction, même pattern, **sans** les deux instructions PAC) :
```
00000001c2612888 <_write>:
1c2612888: mov  x16, #0x4
1c261288c: svc  #0x80
1c2612890: b.lo …
1c2612894: a9bf7bfd  stp  x29, x30, [sp, #-0x10]!     ← pas de pacibsp
1c261289c: bl   … <_cerror>
1c26128a8: d65f03c0  ret                              ← pas de retab
```
`libsystem_kernel.dylib` D21 (extraite du cache arm64) : **0 PAC / 55 294 instructions** (vs 2 589 PAC / 59 392 = 4,36 % dans la version 17.7).

→ **Voilà pourquoi iOS 16.7.16 D21 tourne sur A8 via refract et pourquoi « le mur PAC ne commence qu'à iOS 17 » : le dernier iOS arm64 (non-PAC) jamais construit pour un iPhone est iOS 16.x (A11). iOS 17 n'existe qu'en arm64e.**

### 5.2 Contrôles locaux (binaires arm64 récents, compilés pour silicium Apple en 2026)
- Homebrew `openssl`, `python3` (`Mach-O 64-bit executable arm64`, non-e) : **0 PAC** sur 151 552 + 4 096 instructions scannées.
- Même source C compilée `-O2` avec clang : `-arch arm64` → prologue `stp`, appel indirect `blr x8`, épilogue `ret` (zéro PAC) ; `-arch arm64e` → `pacibsp`, `blraaz x8`, `retab` (tout le trio TRAP).
- `lipo -thin arm64e /bin/ls` (macOS) : 173 PAC / 8 192 instructions = 2,11 % — l'arm64e est partout dès qu'on compile pour la slice PAC.

---

## 6. Fréquence des instructions PAC (échantillon + cache complet)

### 6.1 Cache dyld iOS 17.7 complet (3413 images extraites, 657 579 231 instructions scannées)
```
Instructions PAC au total : 25 923 520  (3,942 %)   ← une instruction PAC toutes les 25
  formes HINT (NOP-sûres ARMv8.0) :  7 490 554  (1,139 %)
  formes TRAP (UNDEFINED ARMv8.0) : 18 432 966  (2,803 %)
  (+768 formes 1716 comptées à part : pacia1716 374, pacib1716 393, autib1716 1 — hint)
```
### 6.2 Échantillon représentatif (scan d'octets = désassemblage, méthode validée §1.2)
| Binaire (iOS 17.7, arm64e) | PAC | Instructions | % |
|---|---|---|---|
| kernel XNU (com.apple.kernel) | 71 171 | 1 931 210 | **3,69 %** |
| libsystem_kernel.dylib | 2 589 | 59 392 | **4,36 %** |
| libdyld.dylib | 1 602 | 37 887 | 4,23 % |
| libsystem_c.dylib | 3 431 | 129 021 | 2,66 % |
| libswiftCore.dylib | 77 917 | 1 392 640 | 5,59 % |
| CoreFoundation | 16 277 | 1 357 824 | 1,20 % |
| WebCore | 423 629 | 11 677 688 | 3,63 % |
| SwiftUI | 452 220 | 7 764 992 | 5,82 % |
| NewsUI2 | 453 466 | 6 207 488 | 7,31 % |
| **cache entier** | **25 923 520** | **657 579 231** | **3,94 %** |
| (contraste) libsystem_kernel **iOS 16.7.16 arm64** | **0** | 55 294 | **0 %** |

Les PAC se concentrent dans le code de contrôle (prologues/épilogues, appels indirects) : le flux **exécuté** est au moins aussi chargé que le flux statique — `objc_msgSend` à lui seul fait 2 auth + 1 branch authentifié par envoi de message.

---

## 7. Coût d'une émulation trap-per-PAC sur A8 — calcul

### 7.1 Mesures réelles (faites sur ce Mac, méthode documentée)
Micro-benchmark (`trapbench.c`, clang -O2, Apple M5, 200 000 itérations, `mach_absolute_time`) :
- **Trap SIGILL émulée** (instruction `0x00000000` = UNDEFINED, handler SIGILL, `uc_mcontext->__ss.__pc += 4`, reprise) : **1 793 ns/trap** — c'est le chemin complet « exception → kernel → signal Mach → handler userspace → sigreturn », celui qu'exigerait une émulation de type Rosetta.
- **Aller-retour syscall minimal** (`write(-1,…)` → EBADF) : **134 ns** — c'est l'ordre de grandeur d'un trap kernel géré *en interne* (exception + ERET, sans livraison de signal).
- Fréquence M5 estimée ~4 GHz (boucle volatile : 2,12 G incr/s ≈ 2 cycles/iter). A8 = **1,4 GHz** (Apple A8 : 2× Cyclone-2 à 1,4 GHz — AnandTech/Wikipedia), µarch plus étroite (caches plus lents).

### 7.2 Recalage sur A8 (fourchettes honnêtes, cycles à 1,4 GHz)
| Architecture d'émulation | sur M5 (mesuré) | recalé A8 (×2,9 fréq. ×1,5–2 µarch) | en cycles @1,4 GHz |
|---|---|---|---|
| Handler **dans le kernel** (pas de signal) | ~134 ns | **~0,4–0,8 µs** | **~550–1 500** |
| Via **signal/Mach** (style Rosetta) | 1 793 ns | **~5–8 µs** | **~7 000–11 000** |
Fourchette basse absolue (exception nue + décode court + ERET, tout chaud) : ~200 cycles. On retient **~200–1 500 cycles (0,14–1,07 µs) par instruction PAC émulée** en émulation in-kernel.

### 7.3 Application au boot
- Instructions exécutées pendant un boot iOS (kernel + launchd + douzaines de démons + SpringBoard) : ordre de grandeur **10⁹–10¹⁰**. Dérivation : Linux *minimal* (noyau seul, jusqu'à /init) se mesure en ~10⁷–10⁸ instructions (méthode QEMU de linux-kernel-module-cheat, issue #53) ; un boot iPhone complet est 1–2 ordres de grandeur au-dessus ; contrôle : A8 à 1,4 GHz × 30 s de boot × 10–25 % d'occupation CPU ≈ 0,4–1,4 × 10¹⁰ instructions.
- Densité PAC **exécutée** : les PAC vivent dans les fonctions et appels (sur-représentées dynamiquement vs les boucles internes) ; fourchette prudente **1–3 %** du flux (statique : 3,9 %).
- Scénario médian : 5 × 10⁹ instructions × 2 % = **10⁸ traps** :
  - à 550 cycles/trap : +5,5 × 10¹⁰ cycles = **+39 s** → boot au moins **×2** ;
  - à 1 250 cycles : +89 s ;
  - via signal (5 µs) : **+8 à 10 minutes de trap pur** → boot ×10+.
- Et ce n'est que le boot : en régime permanent, chaque `objc_msgSend` = 1 `autda` + 1 `brab` (+1 `autdb` au miss) ; chaque retour de fonction non-feuille = `retab`. Une UI iOS fait des millions de msgSend/seconde → **ralentissement permanent ×10–100**. Le kernel lui-même (3,7 % de PAC, `blraa` dans les vecteurs d'interruption) devrait *s'auto-émuler* : le handler d'exception serait du code arm64e… qui trappe aussi (paradoxe d'amorçage : il faudrait d'abord NOP-er les PAC du propre handler de XNU ; faisable en théorie, la falaise de perf reste).

### 7.4 Conclusion coût
**Trap-per-PAC = absurde.** Même l'hypothèse la plus optimiste (200 cycles, densité 1 %) coûte ~×1,5–2 sur TOUT le système ; l'hypothèse réaliste est ×10–100. Une émulation digne de ce nom doit être **statique** (patch/recompilation une fois pour toutes), pas dynamique trap-à-trap.

---

## 8. État de l'art : NOP-PAC et traduction arm64e→arm64 (recherche, sourcée)

### 8.1 Le NOP-PAC existe et est documenté — chez les émulateurs
- **HexHive/taemu** ( Northwestern, émulateur de TrustZone TAs iOS sur x86 via Qiling) — `emulator/scripts/patch_aarch64_auth.py` : désassemble avec capstone et remplace `paciasp/pacibsp/autiasp/autibsp/pacia1716/autia1716/xpaclri/pacia/pacib/autda/autdb…` par **NOP** (`0x1f2003d5`) et `retab/retaa` par **`ret`** (`0xd65f03c0`). C'est LE pattern standard « faire tourner du arm64e sur un hôte sans PAC ».
- **Cylance/macos-arm64-emulation** : guide pour émuler le kernel **macOS arm64e** sur hôte x86 (QEMU patché) — même problème, même approche.
- **ChefKiss Inferno** (ex-QEMUAppleSilicon) : iPhone 11 (A13, arm64e) invité sous QEMU TCG ; le wiki documente des patches du `dyld_shared_cache_arm64e`.
- **QEMU TCG émule FEAT_PAuth par logiciel** (`docs/system/arm/cpu-features.rst`) : propriétés `pauth` (on/off), `pauth-impdef` (algorithme rapide non-crypto), `pauth-qarma3`/`pauth-qarma5` (architecturaux, « quite slow to emulate »). Preuve que l'arm64e *peut* tourner sans matériel PAC — au prix d'un JIT complet (TCG), ~10–50× plus lent.

### 8.2 La scène tweak/jailbreak : pas vraiment du NOP, de la sélection de slices
- Sur A11, le **système lui-même est arm64** (preuve §5.1) : la communauté ne « NOP-e pas les PAC » de tweaks arm64e — elle exige des tweaks compilés **arm64** (packaging `iphoneos-arm64`), parce qu'un dylib arm64e ne charge même pas dans un process arm64 (mauvaise slice).
- Les outils de conversion de paquets vont dans **l'autre sens** : **RootHide Patcher** convertit des tweaks arm(32)/arm64 → arm64e roothide ; **Derootifier** (rootless→rootful). Limites documentées : « RootHide Patcher can automate common structural changes, but it cannot supply that testing » — conversions instables (crashes, freezes rapportés sur r/jailbreak).
- Le NOP-PAC à la taemu **sur dylib tweak arm64e pour A11** ne résoudrait de toute façon pas : (a) le chargement (slice mismatch), (b) les **pointeurs signés stockés en données** — dans le cache dyld, les IMP/method lists/signatures arm64e utilisent le format chained-fixups arm64e (bits d'auth dans les pointeurs), et §3.2 montre libobjc **signant des IMP en mémoire** (`pacia x16, x8` puis `stp`) ; NOP-er sign+auth des deux côtés ne marche que si AUCUN autre chemin ne consomme le pointeur — faux dès qu'interviennent `ldraa` (chargements authentifiés, présents dans le kernel), les vtables XNU (`autda`+`xpacd`), ou le loader lui-même.
- **Aucun traducteur statique arm64e→arm64 complet et public n'existe** (déc. 2026). Les projets qui « portent » iOS ailleurs ont du PAC matériel : KFI (iOS sur Mac Apple Silicon), hakios (iOS 26 arm64e sur Snapdragon 8 Elite — cœurs Oryon ARMv9 **avec** FEAT_PAuth). refract contourne le problème par **donor** (userspace A11 arm64 + kernel tvOS A8) — option morte pour iOS 17 faute de donor (§2).
- Le kernel ajoute un bloqueur de plus pour toute approche par patch : `__PPLTEXT` (PPL) vit dans des pages protégées immuables, et XNU arm64e s'attend à des pointeurs signés (KASLR/CFI) dans ses propres structures (`__auth_ptr` observé dans `__DATA_CONST` du kernel).

### 8.3 Synthèse
Trois familles de solutions au mur PAC, trois verdicts :
1. **Émulation dynamique par trap** (sujet de ce rapport) : ~200–1500 cycles/instruction sur 2,8 % du code → ×10–100. **Absurde.**
2. **NOP/patch statique** (taemu & co) : marche pour des binaires utilisateurs isolés dont on contrôle toutes les données ; inapplicable au cache dyld entier + kernel + PPL d'iOS 17 (pointeurs signés en données, formats de fixups arm64e, pages immuables).
3. **Recompilation depuis les sources** : seule voie saine — mais Apple ne compile plus pour arm64 depuis la fin d'iOS 16 (preuve §2 : plus aucune slice arm64 dans aucun IPSW iOS 17).

---

## 9. Hygiène disque (règle du chantier)

```
AVANT :  /dev/disk3s5  460Gi  394Gi   21Gi avail  (96%)
APRÈS :  /dev/disk3s5  460Gi  391Gi   24Gi avail  (95%)
```
Les 2 IPSW (~13,8 Go), les DMG extraits, les extractions bulk de caches (3,7 + 2,9 Go) et les dumps de désassemblage ont été supprimés ; montages détachés (`hdiutil detach`). **Conservé comme pièces à conviction (~105 Mo)** : `images/kernelcache_17.7_iphone11b_arm64e.raw` (53 Mo), `images/kernelcache_16.7.16_iphone10_arm64.raw` (51 Mo), `images/libsystem_kernel_17.7_arm64e.dylib` + `images/libsystem_kernel_16.7.16_arm64.dylib`, `images/scan_cache_ios17.tsv` (comptage des 3413 images), et tout `outils/` (scan_pac.py, pac_table.json, bancs d'assemblage fam3.s/fam4.s/pac.s, dsc_extract.c, lzfsedec.c).

---

## 10. VERDICT

1. **iOS 17 est compilé exclusivement arm64e.** Preuve n°1 : le seul cache dyld de l'IPSW iOS 17.7 contient 58 fichiers, tous `dyld_shared_cache_arm64e*`, zéro slice arm64 — et aucun appareil iOS 17 n'a jamais eu de build arm64 (iOS 17 = A12+ seulement).
2. **Les instructions PAC sont partout, prouvées par listings réels** : `_write` (`pacibsp`+`retab`), `objc_msgSend` (`autda`+`brab`+`autdb`), CoreFoundation, et **dans le kernel XNU** (71 171 PAC dans le `__TEXT_EXEC`, `blraa`/`autda`/`retab` à l'unité près).
3. **Le mur est bien une question d'instructions** : 2,80 % du cache et 2,81 % du kernel sont des encodages **UNDEFINED sur ARMv8.0** → SIGILL/panic sur A8 dès la première fonction ; les formes hint (1,1 %) ne crashent pas mais n'ont jamais été le problème.
4. **Le contraste est binaire et total** : iOS 16.7.16 (A11) = cache arm64, kernel arm64, 0 PAC sur 7,7 millions d'instructions — voilà pourquoi refract le fait tourner sur A8 ; iOS 17.7 = 26 millions d'instructions PAC dans le seul cache userspace.
5. **Émuler par trap est un cul-de-sac chiffré** : ~200–1500 cycles par PAC sur A8, sur ~2 % du flux exécuté → boot ×2 à ×10, système ×10–100 en permanence ; le kernel devrait s'auto-émuler.
6. **Le NOP-PAC** marche pour des binaires isolés (taemu, émulateurs QEMU) mais ne passe pas à l'échelle du cache dyld + kernel + PPL d'iOS 17 (pointeurs signés en données, chained fixups arm64e, pages immuables).
7. **Aucun donor n'existe pour iOS 17** : la stratégie refract est structurellement morte pour iOS 17 — il n'y a rien à transplanter.
8. **Conclusion : sans recompilation Apple (qui n'arrivera pas) ou sans traduction statique complète arm64e→arm64 (qui n'existe nulle part), iOS 17 ne bootera jamais sur un iPhone 6.** Le mur PAC est confirmé, mesuré, et infranchissable en l'état de l'art 2026.

---

## Résumé (10 lignes)

1. IPSW iOS 17.7 (XR, A12) téléchargé chez Apple, SHA1 vérifié, monté, analysé, supprimé — df avant/après : 21 → 24 Go libres.
2. Le cache dyld d'iOS 17.7 contient 58 fichiers, **tous arm64e, aucun arm64** : aucun donor non-PAC n'existe pour iOS 17.
3. 25 923 520 instructions PAC comptées dans les 3413 dylibs du cache (3,94 % du code ; 2,80 % de formes UNDEFINED-sur-ARMv8.0), méthode double (désassemblage + scan d'encodages dérivés clang) validée 1:1.
4. Listings réels : `_write` = `pacibsp`+`svc`+`retab` ; `objc_msgSend` = `autda`+`brab`+`autdb` ; libobjc signe des IMP en mémoire (`pacia`).
5. Le kernel XNU iOS 17.7 est arm64e : 71 171 PAC dans son `__TEXT_EXEC` (3,69 %), prologues `pacibsp`, appels `blraa x10,x9`, auth de données `autda`+`xpacd`.
6. Contraste : iOS 16.7.16 iPhone 8 Plus (A11, le donor refract) = cache 100 % arm64, kernel arm64, **0 PAC sur 7,7 M instructions**, `_write` sans signature — d'où le verdict « le mur PAC commence à iOS 17 ».
7. Coût d'émulation mesuré sur Mac (trap SIGILL : 1 793 ns ; syscall : 134 ns), recalé A8 1,4 GHz : ~200–1500 cycles (in-kernel) à ~5–8 µs (via signal) par PAC émulée.
8. À 2 % de PAC exécutées sur ~10⁹–10¹⁰ instructions de boot : +39 s à +10 min de surcoût, et ×10–100 en permanence — **trap-per-PAC = absurde**.
9. État de l'art : NOP-PAC documenté chez les émulateurs (taemu : `retab`→`ret`, PAC→NOP ; QEMU TCG émule FEAT_PAuth) ; la scène tweak A11 utilise la sélection de slice arm64, pas le NOP ; aucune traduction statique arm64e→arm64 complète n'existe.
10. **iOS 17 sur A8 est mort au niveau instruction : SIGILL garanti au premier `retab`/`brab`, émulation par trap économiquement absurde, NOP statique inapplicable au kernel/PPL, et zéro donor arm64 dans la nature.**
