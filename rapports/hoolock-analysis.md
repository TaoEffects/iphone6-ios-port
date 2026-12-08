# Cartographie de l'org GitHub HoolockLinux — mission iPhone 6 (n61, A8/T7000)

Date d'analyse : 2026-12-07. Sources : clones locaux dans `repos/` (`iboot_tracer`, `docs-hoolock`, `hBootPatcher-hoolock`, `hKernelFWExtractor-hoolock`, `remote_boot-hoolock`, `HoolockRD-hoolock`, `gaster-hoolock`, `m1n1-hoolock`) + API GitHub (`gh`, compte TaoEffects). Aucune commande n'a touché un téléphone.

---

## 1. Carte de l'org

**Identité** : « Linux on Apple iPhone, iPad, iPod touch, Apple TV and iBridge with A7-A11 or T2 SoC » (`gh api orgs/HoolockLinux`). Org créée 2025-04-08. Auteur principal : **Nick Chan** (towinchenmi@gmail.com), à qui l'on doit aussi le port linux-apple. Autres contributeurs vus : asdfugil, LukeZGD, Alfie/Linus Henze (patch A7 de gaster). C'est « l'Asahi Linux des iPhone A7-A11 » : boot Linux tethered via checkm8, m1n1, noyau patché sur la branche `hoolock`.

14 repos (dont 2 archives, 5 forks) :

| Repo | Rôle | Langue | ⭐ | Dernier push | Pertinence n61 |
|---|---|---|---|---|---|
| **docs** | Doc + outils + polices de boot (A7→A11, iOS 9.0→18.0) | C | 205 | 2026-09-04 | **Cœur** — DTS n61 upstream |
| **m1n1** (fork Asahi, branche `idevice`) | Booter « enherbeur » : mock kernel XNU pour A-appareils | Python/C | 38 | 2026-09-16 | **Cœur** |
| **linux** (fork, branche `hoolock`) | Noyau avec `t7000-n61.dts`, `t7000-n56.dts`, `t7000-j42d.dts` | C | 63 | 2026-09-03 | **Cœur** |
| **iboot_tracer** | Tracer MMIO d'iBoot (pagetables + data abort handler) | C | 10 | 2026-07-22 | **Directe** (A8 support ajouté 2026-06) |
| **hBootPatcher** | Patcher iBoot/iBSS/iBEC/LLB (signature, AES, IORVBAR) | C | 5 | 2026-06-25 | **Directe** |
| **remote_boot** | Chaîne DFU→m1n1 open-source (gaster + hBootPatcher + im4m) | Shell | 4 | 2026-09-15 | **Directe** — `im4m/0x7000.im4m` fourni |
| **hKernelFWExtractor** | Extrait les firmwares d'un kernelcache vers `/lib/firmware` | C | 3 | 2026-05-29 | Moyenne |
| **HoolockRD** | Initramfs de test semi-automatique (`hl_rd=test|shell`) | Shell | 3 | 2026-09-10 | Moyenne |
| **gaster** (fork verygenericname) | checkm8 : pwn DFU + decrypt im4p ; ajouts A7/T2/memR-W | C | 4 | 2026-05-29 | Directe (A8 couvert par upstream) |
| plooshfinder (fork) | Lib de pattern-matching arm64 (utilisée par les patchers) | C | 0 | — | Indirecte |
| linux_old, m1n1_old | Archives des repos précédents | — | — | 2025-03/04 | Nulle |
| .github | Profil org | — | 0 | — | Nulle |
| m1-pmu-gen (fork) | Tables Perf Apple Silicon | — | 1 | 2025-12 | Nulle (M1) |

**Chaîne de boot Hoolock (méthode iBoot, celle qui marche sans rien sur le disque)** — reconstructible depuis `remote_boot-hoolock/remoteboot.sh` :

```
iPhone en DFU (câble normal, aucun flash)
  → gaster pwn            (checkm8 : « Now you can boot untrusted images », remoteboot.sh:143)
  → iBSS iOS 12.4 (n61)   téléchargé d'Apple, decrypté par gaster, patché par hBootPatcher -airs,
                          re-wrappé en IMG4 avec im4m/0x7000.im4m, envoyé via irecovery -f
  → iBEC iOS 12.4         idem (two_stage pour CPID 8960/7000/7001/8000/8001/8003, remoteboot.sh:159-161)
  → DeviceTree (rdtr) + trustcache vide (rtsc) + m1n1-idevice.macho en rkrn
      + monitor-stub.macho en --extra (mock XNU kernel + mock KPP/watchtower, remoteboot.sh:247)
  → m1n1 (iBoot croit restaurer un kernelcache) → Linux Image.gz + dtb + initramfs
```

Sur n61, `remoteboot.sh prep` choisit l'iOS **12.4** (dernier majeur = 12, remoteboot.sh:172-180) — exactement le firmware max de l'iPhone 6. Méthode alternative : pongoOS via checkra1n 0.1337.x (docs/tutorials/SETUP_pongoOS.md), utilisée par le projet Orchard sur iPad Air A7 (orchard/docs/bring-up/j72.md:29-30).

---

## 2. Analyse repo par repo

### 2.1 docs (répo central, 205⭐)
- **Portée** : « Supported firmware versions: iOS/iPadOS/tvOS 9.0 - 18.0 » (docs-hoolock/README.md). Support issues sur GitHub, Matrix The Apple Basement.
- **features/A8.md** : blocs SoC A8 (T7000) — AIC, UART, GPIO, watchdog, PMGR, SMP, cpufreq, I2C en upstream (5.13→6.18 selon bloc) ; **USB2 Device Mode** et RTC et CPU PMU : `linux-apple` ; **Internal Storage : WIP** ; **GPU : TBA** ; Display Pipe : TBA. Par appareil : iPhone 6 = DeviceTree **6.13**, Main Display **6.13**, Brightness **6.15**, Buttons **6.13** (features/A8.md, table « A8 devices »).
- **tutorials/SETUP.md:70** : kernel A7-A8 à compiler avec `CONFIG_ARM64_4K_PAGES` (16K pour A9-A11/T2).
- **hw/DART.md** : doc DART `dart,s5l8960x` (celui de l'A8) ; « Full DART bypass is NOT supported on A7-A11, T2 » ; hw/SMC.md pour le SMC.
- **tools/** : `resize.c` (resize conteneur APFS depuis un iOS jailbreaké) ; « internal storage is currently supported on Apple A11 only » (tools/README.md).
- **binaries/** : `Pongo.bin` précompilé + LICENSE pongoOS.
- **Maturité** : excellente — 26 issues (dont matériel réel : iPad Air 2, iPhone SE 1, iPhone10,4), 1 PR. C'est le hub de support.

### 2.2 m1n1 (fork, branche `idevice`)
Fork d'AsahiLinux/m1n1 avec ~47 commits downstream (orchard/boot/m1n1/README.md:39-40 les chiffre à 47 à sa récente date). Ce qui a été vérifié dans l'historique `git log idevice --not asahi-main` :
- `f8099e8c` Add pre-M1 mock XNU kernel Mach-O → produit `m1n1-idevice.macho` (Makefile:205)
- `f21e3266` Add monitor stub macho for EL3 devices → `monitor-stub.macho` (Makefile:206), le « mock KPP/watchtower »
- `1f4074d9` usb: Add DWC2 USB (le contrôleur USB de l'A8/A9) → USB serial/mass-storage/ethernet pour interagir
- `8a8bc219` Add ANS1 storage, `43ac3430` abstraction main storage, `174a97c0` kboot ANS1 firmware → stockage NVMe A8/A8X (WIP côté kernel)
- `7d25338e`/`8acfe861` smp A7-A11, `c2b15924` armv8.2-a only, `32ca84c7` 4K translation, `80ce9f39` cpufreq A7-A11, `179c02a9` SMC A11/T2, rtkit v10, AKF mailboxes.
- **Usage pour A8** : c'est le bootloader qui remplace XNU après iBEC ; le README de remote_boot le décrit comme « mock XNU kernel and mock XNU watchtower (KPP) respectively » (remote_boot-hoolock/README.md). n61 a besoin des deux fichiers (two_stage=1 → `--extra`, remoteboot.sh:247).

### 2.3 linux (fork, branche `hoolock`)
- `arch/arm64/boot/dts/apple/t7000-n61.dts`, `t7000-n56.dts` (6 Plus), `t7000-j42d.dts` (6 Plus board variant) — vérifié via API (`repos/HoolockLinux/linux/contents/...`).
- FEATURES.md : 86-111 commits non-merge par release mainline, tags `apple-6.13` → `hoolock-7.2` ; gros effort d'upstream (AIC/UART/GPIO/watchdog/PMGR/SMP/cpufreq/I2C déjà dans mainline).
- PRs #1-#5 : NVMe A11/iPad 7/H9P — le stockage interne avance ; rien de spécifique n61.

### 2.4 hBootPatcher — « le patcher d'iBoot »
Déjà nommé dans la mission : c'est bien **un repo de l'org** (`HoolockLinux/hBootPatcher`, « iBoot Patcher »), pas un fichier dans iboot_tracer.
- Détecte tout seul le type d'image : `IMAGE_TYPE_STAGE1` (LLB/iBootStage1/iBSS) vs `IMAGE_TYPE_STAGE2` (iBoot/iBootStage2/iBEC) par recherche des chaînes « iBoot for », « iBEC for », « LLB for », etc. (hBootPatcher-hoolock/src/main.c, `get_image_type()`).
- Drapeaux (src/main.c, usage) :
  - `-s` **signature** : neutralise la validation EKEY/IMAGE4 (`image4_validate_property_callback` redirigée vers un gadget `ret 0`, patches/signature.c:46-53) → permet de booter des images non signées ;
  - `-a` **AES** : patch de l'anticipation mémoire AES (habillage « checkra1n patches », commenté « bring environment closer to booting from pongoOS », src/main.c:34-36) ;
  - `-i` **IORVBAR** : patch d'alignement IORVBAR (aussi de pongoOS/patches.S, cf. README licence) ;
  - `-r` **recfg** : uniquement si `arm-io/aop` présent (A10+), skip sinon.
- Est un **submodule de remote_boot** (`vendor/hBootPatcher`), invoqué `-airs` sur l'iBSS et l'iBEC décryptés (remoteboot.sh:220-223).
- Maturité : 0 issue, 0 PR, code propre (plooshfinder), MIT. C'est l'équivalent open-source du binaire checkra1n/palera1n pour « boot n'importe quoi » depuis DFU.

### 2.5 remote_boot — l'orchestrateur de la chaîne
- README : « m1n1 remote booter, or: Reference open-source HoolockLinux booter » ; BSD-3.
- Submodules : `vendor/gaster`, `vendor/hBootPatcher`, `vendor/hKernelFWExtractor` (`.gitmodules`).
- `im4m/` : im4m pré-fabriqués pour CPID 0x8960 (A7), **0x7000 (A8)**, 0x7001, 0x8000/1/3 (A9), 0x8010/1 (A10), 0x8012 (A10X), 0x8015 (T2) — l'iPhone 6 est dans la liste. Ce sont des blobs de « mesures » qui satisfont le parseur IMG4 de l'iBSS pwné (pas besoin de signature Apple : checkm8 a déjà désamorcé la vérification en amont).
- `empty_trustcache.bin` : trustcache vide passée en `rtsc`.
- Sélection firmware : ≥16 → 16.4 ; ≥15 → 15.1 ; **≥12 → 12.4** (remoteboot.sh:172-180) → n61 = 12.4, le dernier iOS signé pour l'iPhone 6.
- `boot <m1n1-idevice.macho> <monitor-stub.macho>` : iBEC reçoit DeviceTree (rdtr), trustcache (rtsc), kernel « restore » (rkrn) = m1n1, + monitor-stub en extra pour A7-A9.
- Issue #1 (ouverte, iPhone SE 1 A9) : boot kernel 7.0.4 OK, shell USB CDC-ACM OK, boutons OK ; pas de tactile, pas de Wi-Fi — retour matériel réel, état typique « ça boote, pas de drivers périphériques ».

### 2.6 hKernelFWExtractor
Extrait les blobs firmware (ANS/NVMe, Wi-Fi, etc.) embarqués dans un kernelcache XNU décrypté et les sort en layout `/lib/firmware` (README). Utilisé par `remoteboot.sh firmware`. Issue #1 ouverte : « No firmware extracted at all » sur kernelcache iPad 5 (A8X, iOS 15.8.8) → bug réel non corrigé, à considérer comme semi-mature.

### 2.7 HoolockRD
Ramdisk de test (base postmarketOS) : `hl_rd="test"` lance `/bin/hoolocktest`, `hl_rd="shell"` boucle un shell ; reboot auto en fin de tests (README). Pratique pour tester un kernel A8 sans écrire sur le disque. Issue #1 mineure (build.sh fait `rm` de fichiers).

### 2.8 gaster (fork)
Fork de verygenericname/gaster (checkm8). Ajouts Hoolock : A7 fixé (« by Alfie, based on rmsigchks.py by Linus Henze », 47f86f8 ; replug requis sous Linux/libusb pour A7), support T2 partiel, `memread/memwrite` (799c2a4), option libusb dynamique. Pour l'A8/iPhone 6, le gaster upstream fonctionne tel quel (le fork ne change rien pour T7000).

---

## 3. iboot_tracer au niveau code

**Ce que c'est** : un patcher d'image iBoot qui (1) détourne le handler d'exception synchrone d'iBoot, (2) corrompt volontairement ses entrées de pagetable (TTE) pour provoquer des data aborts sur les accès MMIO whitelistés, et (3) émule + journalise chaque load/store fautif sur l'UART. Résultat : une trace `pc:R/W virt@phys=value-width` de chaque accès matériel d'iBoot — la « référence signée par Apple » de l'initialisation du SoC.

**Pipeline de patch** (src/patcher.c `patch_iboot()`, ordre vérifié dans le code) :
1. Trouve `iboot_base`/`iboot_end` via le motif `ldr x1, [pc, ...]` initial (src/patcher.c:27-34) ; réserve le payload entre `text_end` et `ALIGN_UP(text_end, pagesize)` (patches/platform_init_mmu.c:94-96) — « iBoot must itself be sufficiently misaligned for the code to work » (README).
2. `chipid_patch()` : pattern-matche `adr x8, "chip-id"/"board-id"` + `bl` + `cbz` pour localiser `get_chipid()`/`get_boardid()` d'iBoot (patches/chipid.c:36-60).
3. `platform_init_mmu_patch()` : trois motifs par famille (t8010/t8011, t8012, t8015 — patches/platform_init_mmu.c:145-243) pour trouver `platform_init_mmu`, en déduire la taille de page **runtime** : `pagesize = 0x1000` si chip = 0x8960/0x7000/0x7001 (A7/A8/A8X), sinon 0x4000 (patches/platform_init_mmu.c:53-56). Trouve aussi `write_ttbr0` (`msr ttbr0_el1, x0 ; isb ; ret`).
4. `exception_patch()` : localise `arm_synchronous_exception` via `and w1, w8, #0x1ffffff ; ldp x29, x30, [sp], #0x10` et **redirige le handler vers le payload** : `adr[2] = arm64_branch(&adr[2], payload_buf)` (patches/exception.c:33-40).
5. `shellcode_patch()` : copie le payload compilé (shellcode/src/payload.c + entry.S), branche le payload vers `sync_panic` (fallback si le payload ne sait pas émuler), `get_chipid/get_boardid` d'iBoot, remplace `write_ttbr0` par `init_payload` du payload, et stocke le pointeur vers les variables du payload dans l'espace entre `data_end` et son alignement (patches/shellcode.c:44-77).

**Le payload runtime** (shellcode/src/payload.c) :
- `init_payload` (branché sur `write_ttbr0`) : lit chipid/boardid, calcule la pagesize, gère `iBootStage2` (sur A7/A8/A8X/A9, si `ttbr0 & 0x800000000` alors la base est la table L1 : `pt_base += pagesize`, payload.c ~430) puis **corrompt les TTE** de la whitelist : soit `PTE_VALID` clear (translation fault, lent, `HAVE_FAULT_TRACE=1`), soit `PTE_UNPRIV_ACCESS` clear (« no-unprivileged-access », rapide, suffit car « most of iboot runs in EL0 », payload.c:16-20).
- `pt_walk()` : pour 4K (A7/A8/A8X) il suit l'indirection L1→L2 (`l1_ttep = base + addr/0x40000000`, masque 0xffffff000) ; pour 16K c'est linéaire (payload.c:120-150).
- Le handler d'exception émule l'instruction fautive (émulateur load/store repris de m1n1 — README/licence), imprime `pc:R/W virt@phys=value-width_shift` (format détaillé dans README), répare la TTE, réexécute, re-corrompt.
- Sortie : S5L UART sur A7-A11 ; option `HAVE_DOCKCHANNEL=1` pour A10X/T2 uniquement (README build options).
- Config : `shellcode/src/trace_config.h` à créer (whitelist d'adresses, flags, voir l'exemple README ; exemple réel `shellcode/examples/trace_config_t8015_smc.h`).
- Parsers Python post-hoc : `parsers/smc.py` (protocole SMC ASC), `ans.py`/`ans1.py` (stockage NVMe), `akf.py`, `dart_a10.py` — chacun parse un log de trace.

**Support A8/T7000 (l'essentiel pour nous)** :
- README : « Supports S8000, S8001, S8003, T8010, T8011, T8012, T8015 and is designed for iOS 15 iBoots » — **obsolète** : commit `e73fc20` « Support A8/A8X » (2026-06-09, Nick Chan) ajoute T7000/T7001 + S5L8960X : pagesize 4K, walk L1→L2, bits OAB [35:21] pour 4K (shellcode/src/common.h:73-77).
- `soc_info_table` (shellcode/src/common.h:45-70) : `[1] = {10288, 52, 57}` pour 0x7000 et **`[6] = {10294, 58, 57}` « 0x7000 - 0x34 J42d »** — config UART spécifique à J42d = **iPhone 6 Plus** (géré aussi à l'exécution : payload.c:423 `if (index == 0x7000 && get_boardid() == 0x34) // Check j42d`). Le commit `2532003` « Handle J42d » (2025-12-29) et `b819990` « add an entry for j42d » montrent que le traçage A8 a été fait sur un vrai iPhone 6 Plus.
- Le Makefile construit le payload multi-SoC par défaut : `PAYLOAD_SUPPORTED_SOCS = S5L8960X T7000 T7001 S8000 S8001 S8003 T8010 T8011 T8012 T8015` (shellcode/Makefile:29).
- **Contrainte iBoot version** : « designed for iOS 15 iBoots… At least one of 15.0 or 15.4 iBoots should work » (README). MAIS le J42d (6 Plus, max iOS 12.5.8) ne peut pas avoir un iBoot iOS 15 → le traçage T7000 a forcément été fait sur un iBoot **iOS ≤ 12.5**, ce qui est bon signe pour n61 (même génération d'iBoot que le 12.4 utilisé par remote_boot). « On S8000/S8001/S8003, only Stage 2 iBoot is supported » ; A7/A8/A8X/A9 ont `HAVE_IBOOTSTAGE2` (common.h:90) — sur n61 la cible naturelle est l'iBEC/iBootStage2 décrypté du 12.4.
- Entrée du patcher : `<input iboot> <patched iboot>` — l'image doit être **décryptée** (gaster decrypt / ipsw img4 extract), puis renvoyée au téléphone par la même route que remote_boot (iBSS patché qui la charge). L'issue #1 (fermée, k-ozika, 2026-04) confirme l'usage réel : image tracée bootée via irecovery depuis DFU, mais **la sortie UART exige un câble DCSD** (ou équivalent) — un câble USB-Lightning standard n'expose pas le S5L UART (asdfugil dans les commentaires).

**Pourquoi c'est utile pour un port d'OS** : iBoot est le seul code signé qui sache initialiser l'A8 (horloges PMGR, DART, ANS/NVMe, USB, display). Un traceur MMIO donne les séquences d'init exactes (adresse, valeur, ordre) sans rétro-ingénierie statique — c'est la méthode qu'Asahi a utilisée sur M1 (m1n1 est explicitement remercié dans le README pour l'émulateur load/store). Sur la chaîne DFU d'un iPhone 6, on peut booter l'iBEC tracé exactement comme le fait remote_boot (gaster pwn → irecovery -f), et observer sur UART ce qu'iBoot touche avant de charger le kernel — précieux pour debugguer un boot tethered qui meurt tôt (USB, DART, stockage) ou pour documenter l'init ANS de l'A8 (stockage interne WIP dans Hoolock).

---

## 4. Croisements avec refract / n61-patcher / orchard

Méthode : `grep -rni "hoolock|iboot_tracer|ibootpatch|hBootPatcher|gaster|checkm8|pongo"` sur les clones locaux.

**refract** (CelestialSayuki) : **zéro référence** à hoolock/iboot_tracer/hBootPatcher. Il utilise gaster **upstream** (verygenericname, construit par tools/setup.py — README.en.md:61, tools/UPSTREAM.md:16), checkra1n-kpf (vendored, tools/palera1n-kpf/) et iBoot64Patcher/KPlooshFinder via SSHRD_Script (tools/UPSTREAM.md:12). refract et Hoolock sont **deux chaînes parallèles qui ne partagent que gaster-amont et checkm8** : refract fait booter un kernelcache XNU iOS 16 patché sur iPhone 6 Plus (tethered USB), Hoolock fait booter Linux. Aucun emprunt de code détecté dans un sens ou l'autre.

**n61-patcher** : idem, aucune référence Hoolock. Même base d'outils (SSHRD_Script/checkra1n-kpf) que refract.

**orchard** (OrchardLinux, cloné `orchard/`) : **gros consommateur de Hoolock**, cité comme couche plateforme :
- `orchard/routes.toml:31` : la route de boot `boot.ibss` (« gaster and a patched iBSS (and iBEC) on A7 to A11 ») est sourcée **« HoolockLinux/remote_boot@e254a58 »** — Orchard a repris la méthode iBoot de Hoolock telle quelle (chips couvertes : s5l8960x, t7000, t7001, s8000-3, t8010/1/5 + plus).
- `orchard/boot/m1n1/README.md:39-40` : « AsahiLinux c9ef56f plus the 47 commits up to HoolockLinux/m1n1 `idevice` » — Orchard rebasé les commits m1n1 de Hoolock en couches de patchs (« hoolock » merge layer).
- `orchard/docs/bring-up/bootloader/README.md:39-43` : stockage A7/A8/A8X (ANS1), A11 (ANS2/NVMe) « Hoolock » ; l'expérimentation ANS1 « the way Hoolock prototyped ANS » (bootloader/experiments.md:45).
- `orchard/docs/bring-up/j72.md` (iPad Air 1, A7) : boot chain « checkra1n 0.1337.3, Hoolock PongoOS 2.6.3, m1n1, Linux » (:29) et renvois aux docs Hoolock A7/SETUP_pongoOS (:296-297).
- `orchard/docs/bring-up/j85.md:82-84` / `j71t.md` : kernels dérivés de Hoolock linux `6831bc7` ; le nouveau kernel stack Orchard = torvalds + `patches/hoolock` (verbatim, tree-hash verified) — j71t.md:272, :349.
- Orchard ne référence **jamais iboot_tracer ni hBootPatcher nommément** (grep vide) : il consomme les docs, remote_boot, m1n1 et le kernel, pas les outils de debug bas niveau.

**Qui utilise quoi, à quelle étape** :
| Étape | refract / n61-patcher | HoolockLinux | Orchard |
|---|---|---|---|
| Exploit DFU | gaster upstream | gaster (fork, +A7/T2) | gaster (via la méthode Hoolock remote_boot) |
| Patch iBSS/iBEC | iBoot64Patcher + KPlooshFinder (SSHRD) | **hBootPatcher** (-airs) | hBootPatcher (repris de remote_boot) |
| Payload booté | kernelcache XNU patché (iOS 16.7.16) | m1n1 + monitor-stub → Linux | m1n1 (fork layer « hoolock ») → Linux |
| Debug early-boot | — | **iboot_tracer** (UART/DCSD) | — (pas référencé) |
| Firmware blobs | donors IPSW | hKernelFWExtractor | — |

---

## 5. Issues/PRs de l'org — retours réels et bugs

**iboot_tracer** : #1 (fermée) — « how to use this » : utilisateur a booté un iBoot tracé via irecovery/DFU ; **besoin d'un câble DCSD** pour voir l'UART, un câble normal ne suffit pas (échange avec asdfugil). Aucun bug de code signalé. 0 PR.

**docs** (26 issues, 1 PR) — les plus instructifs :
- #17 (ouverte) : A8X internal storage (NVMe) — demandé par un utilisateur d'iPad Air 2 (j82) qui a booté postmarketOS/Nura via **pongoOS** ; confirme que le stockage A8/A8X est WIP et pas encore public.
- #18 (fermée) : partitionnement sur A8X → **bootloop** (retour matériel réel, résolu).
- #19 (fermée) : le driver ANS1 A8X ne démonte pas les FS au halt/reboot.
- #20/#21 (fermées) : iPhone10,4 (A10) — remote_boot compatible iOS 16.7.11, comportement « non-erasing abort » documenté : la méthode iBoot **n'efface pas l'OS existant**, retour au stock possible.
- #25/remote_boot#1 (ouvertes) : iPhone SE 1 (A9, n69u) — kernel 7.0.4 boote, shell USB série interactif OK (CDC-ACM), boutons OK ; **pas de tactile, pas de Wi-Fi**. État typique du projet sur A9, transposable à l'A8 : boot + USB + display OK, périphériques inachevés.
- #24 (ouverte) : rétro-ingénierie APCIe A11 (Wi-Fi) en cours à partir d'un D21 — utilise visiblement les traces (même méthodologie que iboot_tracer).
- #14 (ouverte) : demande usbliter8 pour A12/A13 (pas de checkm8 → hors scope checkm8, mais Cascadia le fait — cf. routes.toml Orchard).
- #12 (ouverte) : « m1n1 keeps booting to my lock screen » — piège pongoOS classique.

**hBootPatcher, HoolockRD** : pas de bug signalé (HoolockRD#1 : détail build.sh).
**hKernelFWExtractor** : #1 (ouverte) : n'extrait **rien** d'un kernelcache iPad 5 iOS 15.8.8 — outil semi-mature.
**linux** : PRs #1-#5 fermées (NVMe A11/iPad 7/T8015) — le stockage interne progresse.
**m1n1** : PR#2 fermée « changes after testing on j517 ».

**Hardware réellement testé (évidence issues + commits)** : iPhone 6 Plus (J42d, commit iboot_tracer), iPhone SE 1 (A9, remote_boot#1), iPad Air 2 (j82, docs#17/#18/#19), iPad mini 2 (J85, docs#26), iPhone10,4 (A10, docs#20/#21), iPad Air 1 (J72, via Orchard), HomePod explicitement exclu faute de test (features/A8.md).

---

## 6. Verdict pour la mission iPhone 6 (n61, iOS moderne vs Linux)

**Ce que l'org nous apporte directement (A8 = citoyen de première classe)** :
1. **La chaîne open-source DFU→Linux existe déjà pour n61, de bout en bout** : `im4m/0x7000.im4m` fourni (remote_boot-hoolock/im4m/), iBSS/iBEC iOS 12.4 auto-téléchargés et patchés par hBootPatcher, DTS `t7000-n61.dts` dans le kernel, display/brightness/boutons upstream depuis 6.13/6.15, USB device-mode (shell série) `linux-apple`. Si la mission dérape vers « boot Linux de debug sur l'iPhone 6 », c'est utilisable **tel quel** (`./remoteboot.sh prep && ./remoteboot.sh boot m1n1-idevice.macho monitor-stub.macho`), sans écrire sur le disque (retour au stock documenté, docs#21).
2. **iboot_tracer est la vraie pépite pour le debug early-boot A8** : support T7000 ajouté et éprouvé sur un vrai iPhone 6 Plus (J42d), payload multi-SoC par défaut, émulateur load/store hérité de m1n1, parsers SMC/ANS/ANS1/DART. Pour notre port : si le boot tethered (refract ou autre) meurt dans iBEC/avant XNU, tracer l'iBEC iOS 12.4 de n61 (décrypté via gaster, comme refract le fait déjà pour son init) donnerait les accès USB/DART/ANS exacts. **Contrainte pratique** : il faut un câble DCSD (UART non exposé sur câble standard — iboot_tracer#1), et l'outil est conçu pour iBoots iOS 15 (mais le J42d ne monte pas au-dessus de 12.5 → l'A8 a de fait été tracé sur iBoot iOS 12.x).
3. **hBootPatcher** est l'équivalent open-source, minimal et lisible, des patchers checkra1n (signature/AES/IORVBAR) — utile comme référence de ce que checkra1n patche, même si refract/n61-patcher n'ont pas besoin de lui (ils bootent un kernelcache via kpf, pas un iBEC modifié).
4. **Le doc Hoolock (features/A8.md, hw/DART.md, hw/SMC.md)** est la meilleure doc publique de l'init matérielle A8/DART hors Apple : à conserver comme référence pour tout port (iOS comme Linux).

**Pour le port « iOS 17/18 » proprement dit (refract)** : valeur indirecte. Hoolock ne touche pas à XNU — c'est un projet Linux. Les seuls ponts utiles sont gaster (déjà utilisé par refract), le doc A8, et iboot_tracer comme outil de diagnostic si l'on veut comprendre ce que fait l'iBEC pendant le boot tethered. Le chantier refract (donors, kpf, boot USB tethered iOS 16.7.16) reste sur SA chaîne ; rien à y importer de Hoolock aujourd'hui.
**Écueils spécifiques aux autres SoC à ne pas généraliser** : dockchannel (A10X/T2), patterns `platform_init_mmu` t8012/t8015, parsers dart_a10 — inutiles sur n61. Le GPU A8 est TBA chez Hoolock, le stockage interne A8/A8X WIP (NVMe ANS1) — si un jour on veut du stockage natif sous Linux sur l'iPhone 6, c'est le fronts à suivre (issues #17-#19).
**Maturité** : outillage de boot mature (remote_boot/hBootPatcher stables, aucun bug ouvert), iboot_tracer jeune mais fonctionnel (36 commits, 1 issue « comment on l'utilise »), hKernelFWExtractor buggy, kernel/docs très actifs (pushes jusqu'à nov./déc. 2026 côté issues). Projet vivant, auteur principal unique (Nick Chan) → risque de bus factor à connaître.

---

## Résumé (10 lignes max)

1. HoolockLinux = « Linux sur iPhone/iPad/Apple TV A7-A11+T2, iOS 9→18 », par Nick Chan ; Asahi-like, basé checkm8+m1n1.
2. L'org fournit une chaîne 100% open-source DFU→Linux qui marche sur l'iPhone 6 : gaster (checkm8) → iBSS/iBEC iOS 12.4 patchés par hBootPatcher → m1n1 mock XNU (+monitor-stub mock KPP) → kernel 4K pages avec `t7000-n61.dts` (display/boutons/brightness OK, GPU TBA, stockage WIP).
3. hBootPatcher vit dans son propre repo (org) : patch signature/AES/IORVBAR des LLB/iBSS/iBEC/iBoot, style checkra1n ; submodule de remote_boot, aucun bug ouvert.
4. iboot_tracer : patche l'iBoot décrypté — détourne `arm_synchronous_exception` + `write_ttbr0`, corrompt les TTE MMIO (fault ou no-EL0-access), émule et trace chaque load/store sur UART ; émulateur repris de m1n1, parsers Python SMC/ANS/DART.
5. Support A8/T7000 ajouté le 2026-06-09 (pagesize 4K, walk L1→L2), avec entrée dédiée J42d = iPhone 6 Plus → traçage réel sur iBoot iOS ≤12 ; sortie UART nécessite un câble DCSD (issue #1).
6. Pour un port d'OS sur n61 : outil de debug early-boot de choix (init USB/DART/ANS par iBoot), à alimenter avec l'iBEC 12.4 décrypté via gaster — aucune commande ne touche le téléphone à la construction.
7. refract et n61-patcher : zéro référence Hoolock (gaster upstream + checkra1n-kpf) — chaînes parallèles ; Orchard, lui, consomme Hoolock en couche plateforme (remote_boot@e254a58, 47 commits m1n1, kernel patches/hoolock).
8. Retours réels : boots OK sur A7-A11 (iPad Air, SE 1, iPhone10,4), bugs typiques = périphériques (pas de tactile/Wi-Fi), partitionnage A8X (résolu), hKernelFWExtractor extrait parfois rien (ouvert).
9. Verdict : adopter docs-hoolock + iboot_tracer pour le debug A8 ; remote_boot comme solution de repli Linux prête à l'emploi ; rien à importer dans refract aujourd'hui.
10. Points morts pour n61 : GPU A8 TBA, stockage interne A8 WIP, dockchannel/dart_a10 = A10X/T2 seulement, A12+ hors scope (pas de checkm8).
