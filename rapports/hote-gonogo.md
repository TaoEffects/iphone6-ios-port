# Hôte d'exploitation go/no-go (jour 0) — chaîne checkm8 iPhone 6 (n61, A8/T7000)

**Date :** 7 déc. 2026 · **Auteur :** session `hote-gonogo` · **Téléphone :** jamais branché (aucune commande USB device n'a été exécutée)

**Verdict court : GO pour le Mac natif Apple Silicon.** gaster est compilé (binaire universel arm64+x86_64), il supporte T7000 (CPID 0x7000, SRTG `iBoot-1992.0.0.1.19`), son mode `pwn` est prouvé RAM-only dans le code. La VM Linux UTM est déconseillée pour checkm8 (sourcé), la PS5 est injoignable, la Surface Go est le plan B Linux bare-metal. La question « hôte Linux x86_64 » du prompt initial n'est plus pertinente pour la chaîne de référence : refract/n61-patcher sont macOS-first, et le Mac fait tout.

---

## 1. État de l'outillage compilé / vérifié (preuves)

### 1.1 Environnement hôte Mac (vérifié ce jour, lecture seule)

| Élément | État | Preuve (commande passée) |
|---|---|---|
| macOS | 27.3 (Build 26C5047e) | `sw_vers` |
| Xcode | 27.2 (27B52), `/Applications/Xcode.app`, `xcode-select -p` OK | `xcodebuild -version` |
| SDK iPhoneOS | `iPhoneOS27.2.sdk` présent | `xcrun --sdk iphoneos --show-sdk-path` |
| SDK MacOSX | `MacOSX27.2.sdk` présent | idem |
| Homebrew | 7.0.19, `/opt/homebrew` | `brew --version` |
| libusb | **installé** (`libusb`, `libusb-compat`) | `brew list` |
| lsusb (usbutils) | **absent** — normal sur macOS ; pas besoin (cf. §6, on utilise `system_profiler`) | `which lsusb` → rien |
| Python | 3.15.2 (`/opt/homebrew/bin/python3`), `venv` OK — requirements refract = 3.10+ ✓ (capstone OK sur 3.15, cf. §8) | `python3 --version` |
| usbmuxd | **service système actif** (`com.apple.usbmuxd`, `/Library/Apple/System/Library/LaunchDaemons/com.apple.usbmuxd.plist`) | `launchctl print system/com.apple.usbmuxd` |
| Disque | 21 Gi libres | `df -h /` |
| Réseau | github.com OK, assets.checkra.in OK | `curl -sI` |

### 1.2 gaster : compilé et exécuté (sans téléphone)

- Source compilée : clone local `repos/gaster-hoolock` = **fork HoolockLinux/gaster** (remote `origin`), dont l'`upstream` déclaré est `verygenericname/gaster` — le gaster de la chaîne SSHRD_Script (README : « Modified For SSHRD_Script / Fixes A10x »).
- Compilation : `make` (cible par défaut `macos`) → **aucune erreur**, 1 warning bénin (cast C++ dans lzfse.c).
- Résultat : `repos/gaster-hoolock/gaster` — **Mach-O universel [x86_64 + arm64]**, 121 Ko → **natif sur Apple Silicon, zéro Rosetta**.
- Exécution sans téléphone (sûre, ne touche rien) : `./gaster` affiche son usage : `reset`, `pwn`, `decrypt src dst`, `decrypt_kbag kbag`, `readmem addr`, `writemem addr value`.
- **Note :** le mode s'appelle `gaster pwn` (pas `-p`). C'est le seul mode d'exploitation.

### 1.3 La chaîne complète (submodules) — `tools/setup.py` de n61-patcher

`repos/n61-patcher/tools/setup.py` fait, dans l'ordre (code lu, lignes citées) :
1. `git submodule update --init` pour SSHRD_Script, img4lib, devicetree-parse, DyldExtractor, **gaster** (setup.py:26-28) ;
2. clone sparse de dualra1n (binaires Darwin : Kernel64Patcher, kairos…) ;
3. `make` lzfse + img4 (img4lib), `make` devicetree-parse (setup.py:51-55) ;
4. **construit gaster depuis la source** : `make -C tools/gaster macos` puis copie vers `tools/SSHRD_Script/Darwin/gaster` (setup.py:58-63) — « sshrd.sh downloads gaster only when this path is missing; that download is unreliable » ;
5. copie du donor apfsios14, `fetch_checkra1n()` (télécharge + découpe le DMG checkra1n 0.12.4, cf. §4) ;
6. `pip install --target tools/bin/pydeps progressbar2 typing_extensions`.

Le submodule gaster épinglé par n61-patcher **et** refract est `verygenericname/gaster @ d4b98423ee92935ba04646ea41a1ed74a27202a1` (vérifié : `git ls-files --stage`) ; SSHRD_Script est épinglé à `d99ec4a19172b87d80fd9dea25eabf39291425a0` dans les deux repos. J'ai vérifié **au niveau de ce commit upstream** (fetch du `gaster.c` brut sur GitHub) que la table contient bien `SRTG:[iBoot-1992.0.0.1.19] → cpid 0x7000`, `patch_addr 0x100007E98`, `DFU_MODE_PID 0x1227`, et le spray `cpid == 0x7000` — identique au fork hoolock que j'ai compilé : les valeurs A8 ne diffèrent pas entre les deux.

**État final : `tools/setup.py` exécuté ce jour — exit 0, chaîne complète en place.** Détail en §8. Le clone SSHRD_Script a été le plus long (~25 min, gros binaires) ; tout le reste s'est enchaîné sans erreur.

Autre outillage vérifié en lecture dans les repos :
- `repos/refract/tools/doctor.py` — « Read-only Mac/Python/tool audit » (ligne 2) : audit hôte sans téléphone, vérifie Python 3.10+, SDKs macosx/iphoneos, les tools du target, les imports capstone/progressbar/typing_extensions. **Utilisable dès maintenant** pour l'audit hôte.
- `repos/refract/tools/vendor/linux/x86_64/` — apfs-fuse, ldid, **usbmuxd-legacykit** précompilés : l'écosystème garde un chemin Linux secondaire (avec `fetch_checkra1n_linux.py`), mais la chaîne de référence est macOS (badge README `Host: macOS + Xcode`, `repos/refract/README.md:21`).
- Le submodule `tools/gaster` et `tools/SSHRD_Script` étaient **vides** avant setup.py (clonés sans `--recursive`) — c'est pour ça que la compilation de référence a été faite depuis `repos/gaster-hoolock`.

---

## 2. checkm8 sur A8 (T7000) : sources et code

### 2.1 Sources publiques

- **Wikipedia — Checkm8** (https://en.wikipedia.org/wiki/Checkm8) : « checkm8 is an unpatchable Boot ROM exploit […] It affects all devices from **iPhone 4s to iPhone X** » (A5→A11). L'iPhone 6 (A8, T7000) est dedans. UAF dans le stack USB DFU du BootROM, exploité en mode DFU.
- **The Apple Wiki — Checkm8 Exploit** (https://theapplewiki.com/wiki/Checkm8_Exploit) : « CVE-2019-8900 […] processors between an **A5 and an A11** […] the exploit works by taking advantage of vulnerabilities in the **USB DFU stack** ».
- **checkra.in** (https://checkra.in/) : « Jailbreak for **iPhone 5s through iPhone X, iOS 12.0 and up** » — l'iPhone 6 sous iOS 12.5.8 est exactement le public de checkra1n, qui repose sur checkm8.
- **Nuance d'honnêteté :** le `checkm8.py` **master d'ipwndfu** (https://github.com/axi0mX/ipwndfu/blob/master/checkm8.py) ne contient **pas** de `DeviceConfig` pour 0x7000 (liste : 8947, 8950, 8955, 8960, 8002, 8004, 8010, 8011, 8015). Le support A8 vit dans **gaster** (et checkra1n, King, etc.) : un article Medium (https://medium.com/@saadanashraf86/…) mentionne une équipe qui a forké checkm8 « to implement support for the **iPhone 6 Plus (CPID: 7000)**, a device not originally supported in the main repo ». **Preuve terrain que ça marche sur iPhone 6** : le repo pgarba/King affiche un dump réel `CPID:7000 … SRTG:[iBoot-1992.0.0.1.19] PWND:[checkm8] — Saved: SecureROM-t7000si-RELEASE-1992.0.0.1.19.dump` (https://github.com/pgarba/King). Même SRTG que notre table gaster → notre appareil exact est couvert.
- **theiphonewiki.com/wiki/Checkm8** : bloqué à la lecture automatisée (« the site does not allow automated access ») — je m'appuie sur The Apple Wiki + Wikipedia, qui disent la même chose.

### 2.2 Le code : T7000 est dans gaster, le DFU 05ac:1227 est le mode attendu

gaster n'identifie pas le SoC par nom mais par la **chaîne SRTG (version iBoot) du numéro de série USB** en DFU :

- `repos/gaster-hoolock/gaster.c:598-601` :
  ```c
  } else if(strstr(usb_serial_num, " SRTG:[iBoot-1992.0.0.1.19]") != NULL) {
          cpid = 0x7000;                       // T7000 = Apple A8 = iPhone 6
          config_overwrite_pad = 0x500;
          patch_addr = 0x100007E98;
  ```
  (bloc complet : memcpy_addr 0x100010E70, insecure_memory_base 0x180380000, etc., gaster.c:598-610). iPhone 6 iOS 12.5.x = iBoot 1992.0.x → ce sera la branche prise. (Mêmes valeurs vérifiées dans l'upstream épinglé d4b9842.)
- **Le spray A8** : `gaster.c:904` — `if(cpid == 0x7001 || cpid == 0x7000 || cpid == 0x7002 || …)` → boucle stall/leak (heap spray « old-style » A6/A7/A8 décrite par https://haiyuidesu.github.io/posts/checkm8/ : « for some older devices such as the A7/A6/… ones […] the Heap Grooming would become a Heap Spraying »).
- **Le payload A8** : `gaster.c:1066` — cpid 0x7000 reçoit `payload_notA9_bin` (arm64).
- **Match VID/PID DFU** : `gaster.c:33` `#define APPLE_VID (0x5AC)`, `gaster.c:40` `#define DFU_MODE_PID (0x1227)` ; `gaster.c:1291` `init_usb_handle(handle, APPLE_VID, DFU_MODE_PID)` dans `gaster_checkm8` ; côté macOS le matching IOKit se fait sur `kUSBVendorID`/`kUSBProductID` (`IOServiceGetMatchingServices`, gaster.c:364-366) et gaster affiche :
  ```
  [IOKit] Waiting for the USB handle with VID: 0x5AC, PID: 0x1227
  ```
  (gaster.c:360). **05ac:1227 est donc exactement ce que gaster attend** — le même test en natif macOS : `system_profiler SPUSBDataType` doit montrer « Apple Mobile Device (DFU Mode) » avec Product ID 0x1227.

---

## 3. gaster `pwn` : RAM-only prouvé (code cité)

Le mode `pwn` (`gaster.c:1778` → `gaster_checkm8`, gaster.c:1281-1327) déroule 4 stages USB (RESET → SETUP → SPRAY → PATCH), chacun fait uniquement des **transferts de contrôle USB** (stall, leak, `DFU_DNLOAD`) : `checkm8_stage_reset` (gaster.c:840), `checkm8_stage_setup` (gaster.c:851, transfers asynchrones annulés au timing près), `checkm8_stage_spray` (gaster.c:900), `checkm8_stage_patch` (gaster.c:1012). Le « PATCH » envoie le blob via `DFU_DNLOAD` par paquets de 0x800 (gaster.c:1257-1261) — un download DFU, qui par conception atterrit dans le **buffer SRAM** d'iBoot, jamais en flash.

Ce que fait le payload une fois exécuté en SRAM (`payload_notA9.S`, celui du cpid 0x7000) — il n'y a **que 3 actions** :

1. **Copier un second payload en RAM** : `payload_dest` = fin du trampoline de boot (`boot_tramp_end - …`, gaster.c:1157), copie via `memcpy_addr` = le memcpy d'iBoot (payload_notA9.S:33-40). Adresses 0x1000xxxx/0x1803xxxxx = **SRAM**.
2. **Écrire ` PWND:[gaster]` dans la variable `gUSBSerialNumber`** (chaîne en RAM, payload_notA9.S:46-52) : c'est le drapeau « pwned ». Détail vérifié au hexdump : le `.asciz " PWND:[checkm8]"` du `.S` (payload_notA9.S:65) est un **placeholder** — la struct hôte `notA9.pwnd` (gaster.c:157 `pwnd_str = " PWND:[gaster]"`, gaster.c:1155) recouvre exactement les 96 derniers octets du `.bin` (216 = 120 code + 16 PWND + 80 pool), donc le serial final porte bien ` PWND:[gaster]`, que gaster détecte en `gaster.c:814` (`strstr(usb_serial_num, pwnd_str)`) pour sortir de la boucle avec :
   ```
   Now you can boot untrusted images.
   ```
   (gaster.c:1325).
3. **Patcher la vérification de signature d'iBoot EN MÉMOIRE** : payload_notA9.S:58-60
   ```asm
   mov w0, #0xD2800000      ; l'instruction « mov x0, #0 », encodée comme littéral
   ldr x1, =patch_addr      ; 0x100007E98 (gaster.c:601) = code iBoot en SRAM
   str w0, [x1]             ; 4 octets écrits dans le code iBoot chargé en RAM
   ```
   iBoot est chargé du BootROM/LLB **en SRAM** au boot DFU ; ce patch rend la fonction de validation d'image « toujours OK » pour la session en cours. Rien n'est gravé : au reboot, tout disparaît.

**Preuve négative :** `grep -i "nand|flash|ipsw|restore" gaster.c` → **0 résultat**. Le iBoot DFU n'a pas de chemin d'écriture NAND (la restauration iTunes écrit le flash depuis un iBEC/noyau d'installation, pas depuis le iBoot DFU). Les autres modes de gaster sont du même tonneau :
- `readmem` (gaster.c:1699) : lecture de 16 octets en RAM via le hook USB du payload → **lecture seule** ;
- `decrypt`/`decrypt_kbag` (gaster.c:1631, 1736) : appel du **moteur AES matériel** avec la clé GID (buffers en RAM, rien n'est exposé ni gravé) → **lecture seule** (permet de déchiffrer iBSS/iBEC de l'IPSW, cf. §7) ;
- `writemem` : écrit des octets à une adresse **RAM** arbitraire → RAM-only (outil de recherche, à ne lancer que sur des adresses réfléchies) ;
- `reset` : clear du status DFU + reset USB — sans effet persistant.

**Conclusion §3 : `gaster pwn` ne peut pas toucher le flash.** Pire cas si l'exploit foire : le DFU iBoot panique → écran noir → on re-entre en DFU (Home+Power 8-10 s) et on recommence. C'est récupérable à 100 %, conformément au rail de sécurité du prompt initial.

---

## 4. checkra1n 0.12.4 sur Mac Apple Silicon : la chaîne ne l'exécute JAMAIS

### 4.1 Ce que fait réellement `fetch_checkra1n.py` (code lu)

`repos/n61-patcher/tools/fetch_checkra1n.py` traite le DMG officiel **comme un paquet donneur de fichiers**, pas comme un logiciel :
- télécharge le DMG officiel **épinglé par SHA-256** `754bb6ec…fe07b` (l.17) depuis `assets.checkra.in/downloads/macos/…/checkra1n beta 0.12.4.dmg` (l.18), vérifie le hash (l.83) ;
- monte le DMG avec `hdiutil` (macOS uniquement, l.39) ;
- lit le binaire `checkra1n.app/Contents/MacOS/checkra1n` **comme des octets** (l.19, 86) ;
- **découpe à l'offset** les fichiers du ramdisk embarqués dans le binaire (l.21-28, 94) : `patch_dyld.ios` @0x64ad3b, `payload` @0x666d3b (116768 o), `sbin/launchd` @0x690d3b, `usr/lib/dyld` @0x699d3b, etc. ;
- reconstruit l'image HFSX « overlay » (binpack : bash, dropbear, coreutils…) depuis le flux UDIF embarqué (`overlay_image`, l.49+ ; l.98) et en extrait `loader.app`.

→ **Le binaire checkra1n n'est jamais lancé** : ni sur le Mac, ni contre le téléphone. Il sert de source de **userland iOS 12-compatible** (c'est l'option « checkra1n » du target : « offline KPF, userland tools and USB SSH », `repos/n61-patcher/targets/n61_ios13.py`, feature `checkra1n`).

### 4.2 Où passe le téléphone alors ? gaster + irecovery, pas checkra1n

- `deploy_checkra1n.py` (n61-patcher/tools) **n'utilise pas non plus l'app checkra1n** : il installe le userland découpé dans **SystemB** via le ramdisk SSH (`Ramdisk`, montage `/mnt6`) — c'est de l'**écriture flash** (phase « install », pas jour 0, INTERDIT sans feu vert).
- `jailbreak_mode.py` (refract/core) concerne les layouts palera1n rootless/rootful **iOS 15+** — hors sujet pour un iPhone 6.
- Le boot effectif est fait par la chaîne documentée du target n61 (`targets/n61_ios13.py`, champ `boot_chain`) : « **gaster pwn/reset → iBSS → iBEC → DT(devicetree) → TC(firmware) → KC → bootx** », et `sshrd.sh` (commit épinglé d99ec4a1, lu sur GitHub) confirme : `gaster pwn`, `gaster reset`, puis `irecovery -f iBSS.img4 / iBEC.img4 / ramdisk / devicetree / kernelcache`, `irecovery -c bootx`. **Aucune ligne n'exécute checkra1n.**

### 4.3 Rosetta 2, pour être complet

Irrelevant pour notre chaîne (§4.1), mais documenté : checkra1n 0.12.4 est un binaire **x86_64** ; la 0.12.3 a apporté le « preliminary support for Apple Silicon Macs » (https://checkra.in/, https://www.techacrobat.com/checkra1n-jailbreak/) et il y a une preuve récente d'exécution sous Rosetta sur Mac AS : issue OrchardLinux/tools#33 — « checkra1n 0.12.4 (x86_64, Rosetta) » sur macOS 27.2.1, « 0.12.4 does start iOS: 3 of 3 on this Mac » (https://github.com/OrchardLinux/tools/issues/33 ; la même note précise « None of the runs in this table wrote to the iPad's storage »). Les vieux FAQ « checkra1n does not currently work on Apple Silicon » datent d'avant la 0.12.3. **Donc même si un jour on voulait lancer checkra1n sur le Mac AS : ça marche sous Rosetta.** Notre gaster, lui, est arm64 natif.

---

## 5. Comparatif des 4 hôtes + recommandation

| Critère | (a) Mac Apple Silicon natif | (b) VM Linux UTM (passthrough USB) | (c) PS5 (SSH « ps5win ») | (d) Surface Go |
|---|---|---|---|---|
| Statut vérifié jour 0 | ✅ tout vérifié (§1) ; gaster arm64 natif compilé | Non testé (déconseillé, sourcé) | ❌ **injoignable** : `ssh ps5win` → `connect to host 192.168.1.18 port 22: Operation timed out` | État inconnu (éteinte ?) |
| Adéquation checkm8 | IOKit natif, usbmuxd système actif, pas de couche USB virtuelle | **Contre-indiqué par l'écosystème** : palera1n README : « palera1n will not work in VirtualBox, VMware or any virtual machine that doesn't support PCI passthrough » (https://github.com/palera1n/palera1n) ; cfw.guide : « If you are trying to use a Virtual Machine software… you will not succeed » (https://ios.cfw.guide/installing-palera1n/) | Inconnu (pas d'accès) | Faisable en Linux **bare-metal** (le palera1n guide cite les VMs comme bloquantes, pas les machines physiques) |
| Preuve terrain | orchard issue #33 : checkm8/checkra1n utilisés sur Mac AS macOS 27.x | Port WSL2 de checkm8 : « las 3 fases corren, pero el timing no da — se requiere Linux bare-metal » (https://github.com/sebastianl1/chark8) ; échecs checkm8 en WSL (https://github.com/tr4m0ryp/tr4mpass/issues/103, /143) | — | — |
| Pourquoi le timing casse en VM | — | checkm8 dépend de transfers USB **asynchrones annulés au tour près** (gaster.c:851-863, `USB_ABORT_TIMEOUT_*` ; https://haiyuidesu.github.io/posts/checkm8/ : « async (or non-blocking) transfer with a pretty short timeout ») + **ré-énumérations** du device entre chaque stage (`reset_usb_handle`, gaster.c:1306). La pile USB émulée QEMU/UTM ajoute gigue et latence ; UTM annonce le passthrough USB (https://docs.getutm.app/guest-support/sharing/usb/) mais l'exploit est précisément le cas qui souffre | — | — |
| Écosystème chaîne | **Cible officielle** : badge `Host: macOS + Xcode` (refract README.md:21) ; `hdiutil` requis par fetch_checkra1n.py ; binaire `Darwin/` de SSHRD_Script ; `make macos` gaster ; Xcode dsc_extractor dispo | Linux supporté partiellement (refract : `fetch_checkra1n_linux.py`, `vendor/linux/x86_64` avec apfs-fuse/ldid/**usbmuxd-legacykit**) — utile pour l'outillage Hoolock/Orchard (Linux-first), pas pour la chaîne de référence | — | idem (b) |
| Risque pour le téléphone | Aucun (§3 : RAM-only) | Échec d'exploit = re-DFU (récupérable), mais perd du temps et fausse le diagnostic | — | — |

**Recommandation :**
- **Hôte principal : le Mac natif.** C'est la cible de l'écosystème, tout y est déjà installé et vérifié, gaster y est arm64 natif, usbmuxd tourne, et le risque téléphone est nul. Le « hôte Linux x86_64 » du prompt initial est **obsolète pour cette chaîne** : refract/n61-patcher sont macOS-first ; il ne reste pertinent que pour l'outillage Hoolock/Orchard (repos Linux-natifs déjà clonés dans le chantier), qui peut d'ailleurs se compiler sur le Mac aussi (le Makefile gaster-hoolock a la cible `libusb` en plus de `macos`).
- **Plan B : la Surface Go en Linux x86_64 bare-metal** (pas en VM) — uniquement si un besoin Linux-natif émerge (Hoolock/Orchard, expériences kernel) : installer Linux x86_64 (Ubuntu/Arch), `usbutils` + `libusb` + Python 3.10+, cloner la chaîne, `make libusb` (gaster statique) — refract fournit même `usbmuxd-legacykit` précompilé pour ça. La PS5 : **hors-jeu** (injoignable ; et un OS console même « sous Linux » resterait à vérifier côté USB host, écran d'attache, etc.). Si elle réapparaît, `ssh ps5win 'uname -a'` tranchera, mais elle n'apporte rien que le Mac n'a pas.
- **La VM UTM : non pour checkm8.** Pas besoin d'aller chercher des ennuis de timing USB pour un exploit qui repose sur des annulations de transfers au millier de cycles près.

---

## 6. Checklist go/no-go EXACTE (à exécuter quand le téléphone sera branché)

**Objectif du test :** voir `05ac:1227` sur l'hôte + `gaster pwn` qui répond « pwned » (RAM-only). Pas de restauration, pas d'IPSW, pas de montage, pas d'écriture flash. À la fin : le tel re-boote proprement (ou reste en DFU pwné, sans conséquence) — dans les deux cas rien n'a changé sur le flash.

**Classification :** 🟢 **lecture seule** (rien n'est écrit, ni côté tel ni côté disque) · 🔵 **RAM-only (tel)** (écrit uniquement la SRAM du tel, disparaît au reboot, ne peut pas bricker) · 🔴 **écriture flash — INTERDIT sans feu vert explicite**.

### Phase A — pré-vol SANS téléphone (🟢 tout du long, déjà exécuté ce jour — résultats en §7-8)

```sh
# A1 🟢 lecture seule — audit hôte refract (attendu : host/python/SDKs OK ; [ERROR] tools :
#    submodules du clone refract non initialisés — pas bloquant, la chaîne provisionnée est
#    celle de n61-patcher ; doctor.py n'existe que chez refract)
cd /Users/tao/Documents/iphone6-chantier/repos/refract
python3 tools/doctor.py --target n56-ios15

# A2 🟢 lecture seule — vérifier les artefacts de la chaîne n61 (déjà ✅ : §8)
cd /Users/tao/Documents/iphone6-chantier/repos/n61-patcher
file tools/SSHRD_Script/Darwin/gaster tools/SSHRD_Script/Darwin/irecovery   # universels x86_64+arm64
ls donors/checkra1n/ramdisk-files/ donors/checkra1n/overlay-files/ donors/checkra1n/loader.app/

# A3 🟢 lecture seule — dry-run du patcher (imprime la sélection, n'inspecte pas le tel, n'écrit rien)
#    (déjà exécuté : exit 0, cf. §8)
.venv/bin/python n56patcher.py list --target n61-ios13
.venv/bin/python n56patcher.py all --target n61-ios13 --workdir build/n61-current --dry-run
```

### Phase B — branchement + DFU (manip physique, aucune commande)

iPhone 6 en DFU (guide n61-patcher `docs/N61.md:96`) : câble data (USB-A→Lighting recommandé), écran **totalement noir** ; **Home + bouton latéral 8-10 s**, lâcher le latéral, garder Home jusqu'à détection. Si logo Apple → c'est raté, recommencer.

### Phase C — test go/no-go (l'exploit)

```sh
# C1 🟢 lecture seule — le DFU est-il visible sur l'hôte ?
system_profiler SPUSBDataType | grep -B2 -A8 "Apple Mobile"
#    ATTENDU : « Apple Mobile Device (DFU Mode) » avec « Product ID: 0x1227 » et « Vendor ID: 0x05ac (…) »

# C2 🟢 lecture seule — identification par irecovery (affiche CPID/SRTG/ECID, écrit rien)
cd /Users/tao/Documents/iphone6-chantier/repos/n61-patcher/tools/SSHRD_Script
./Darwin/irecovery -q
#    ATTENDU : CPID: 0x7000 · SRTG: [iBoot-1992.0.0.1.19] · MODEL: n61ap · PRODUCT: iPhone7,2 · ECID: …

# C3 🔵 RAM-only (tel) — LE test go/no-go : checkm8
./Darwin/gaster pwn
#    ATTENDU : « CPID: 0x7000 », stages RESET/SETUP/SPRAY/PATCH, puis :
#    « Now you can boot untrusted images. »
#    → GO si cette ligne sort. Échec = retry depuis C1 (le tel est resté en DFU, rien n'a bougé).

# C4 🟢 lecture seule — confirmer le flag « pwned » dans le serial
./Darwin/irecovery -q | grep PWND
#    ATTENDU : « … SRTG:[iBoot-1992.0.0.1.19] PWND:[gaster] … »

# C5 🟢 lecture seule (RAM) — preuve de lecture mémoire du iBoot pwné (optionnel, jolie preuve)
./Darwin/gaster readmem 0x100000280
#    ATTENDU : les octets « iBoot-1992.0.0.1.19 » (même adresse que le dump King sur T7000).
#    NB : readmem relance checkm8 si le tel n'est pas déjà pwné (gaster.c:1699) — RAM-only dans
#    tous les cas ; après C3 il détecte PWND et lit seulement.

# C6 🔵 RAM-only (tel) — optionnel : test du moteur AES GID (ne renvoie pas la clé, déchiffre un buffer)
./Darwin/gaster decrypt_kbag 0000…0000   # 96 zéros hex, cf. sshrd.sh qui fait pareil
#    ATTENDU : un kbag déchiffré (preuve que le payload tourne), rien d'écrit
```

**Fin du test go/no-go.** Pour rendre le tel à son état : le laisser rebooter (`gaster reset` 🟢 puis boutons, ou simplement Power+Home 8 s → il reboote iOS 12.5.8 normalement). Le flag PWND et le patch signature vivent en SRAM : ils s'évaporent au reboot.

### Commandes à NE PAS lancer ce jour-là (classification)

| Commande | Classification | Pourquoi |
|---|---|---|
| `sshrd.sh 12.5.8` (boot du ramdisk SSH) | 🔵 RAM-only (tel) **mais phase suivante** | Boot d'un ramdisk en RAM (gaster pwn + irecovery) ; ne lance **pas** au jour 0 : le ramdisk peut monter des volumes (guide : ne pas monter s2 chiffré). À faire au tour suivant, feu vert implicite par la mission, pas d'écriture flash à condition de ne jamais monter en écriture |
| `irecovery -c setenv …` / `irecovery -c saveenv` | 🔴 **écriture flash (NVRAM)** | `saveenv` grave la NVRAM ; dans sshrd.sh, `setenv oblit-inprogress 5` + `saveenv` = **effacement du device** |
| `n56patcher.py install/rootfs/all` | 🔴 écriture flash | Crée SystemB/DataB, écrit l'arbre iOS 13 : c'est LA modification flash — feu vert explicite + plan vérifié requis |
| `deploy_checkra1n.py` | 🔴 écriture flash | Écrit le userland dans SystemB (/mnt6) |
| `irecovery -f` de bundles non vérifiés, futurerestore, tout IPSW | 🔴 écriture flash (ou risque de brick en cascade) | Hors périmètre jour 0 |
| `gaster writemem <addr>` | 🔵 RAM-only mais dangereux pour la session | Écrit en RAM tel à une adresse arbitraire : à réserver aux expériences réfléchies (iboot_tracer), jamais « pour voir » |
| Restauration iTunes/Finder, `idevicerestore` | 🔴 écriture flash | Évidemment interdit sans feu vert |

---

## 7. Ce qui manque avant le premier branchement

1. ~~**Finir `tools/setup.py`**~~ **✅ FAIT** (exit 0) : submodules SSHRD_Script/gaster/img4lib/dualra1n + builds + DMG checkra1n découpé. `Darwin/gaster` et `Darwin/irecovery` sont en place, universels.
2. ~~**Le venv Python**~~ **✅ FAIT** : `.venv` créé, capstone 5.0.9 installé (wheel cp315 — pas de souci sur Python 3.15), `n56patcher.py list` et `all --dry-run` passent (exit 0). Pour refract lui-même, sa mécanique `tools/bin/pydeps` + `doctor.py` gère ses propres pins.
3. ~~**Vérifier `irecovery`**~~ **✅ FAIT** : universel x86_64+arm64 (natif AS), réponse gracieuse sans device (« ERROR: Unable to connect to device »). Les seuls x86_64 du lot (img4tool, iproxy, iBoot64Patcher) tourneront via Rosetta — prouvé fonctionnel sur macOS 27.x (§4.3).
4. **Câble USB-A → Lightning de qualité** (les câbles USB-C→Lighting posent des problèmes d'entrée DFU documentés : palera1n/cfw.guide, §5). Le Mac a les ports qu'il faut. **C'est le seul achat/objet manquant.**
5. **Rien d'autre pour le jour 0.** L'ECID sera lu par `irecovery -q` (C2) et servira plus tard ; les IPSW (12.5.8 natif + donors iOS 13.7 : N66/N71/J96) ne sont nécessaires qu'aux phases extract/build — pas pour le go/no-go. Pas d'IPSW à télécharger tant qu'on n'écrit rien.

---

## 8. Statut final de `tools/setup.py` — exécuté, exit 0, tout est en place

Exécuté pendant la rédaction (`python3 tools/setup.py` dans n61-patcher). Vérifications disque après coup :

| Artefact | État vérifié |
|---|---|
| `tools/SSHRD_Script/` (submodule @ d99ec4a1) | ✅ cloné : `sshrd.sh`, `Darwin/`, `Linux/`, `sshtars/` |
| `tools/SSHRD_Script/Darwin/gaster` | ✅ **construit depuis la source par setup.py** (`make macos` sur le submodule @ d4b9842) : Mach-O **universel x86_64+arm64** → natif AS |
| `tools/SSHRD_Script/Darwin/irecovery` | ✅ présent, **universel x86_64+arm64** ; testé sans téléphone : « ERROR: Unable to connect to device », exit 255 → réponse gracieuse |
| Autres Darwin | ✅ KPlooshFinder (universel), img4tool/iproxy/iBoot64Patcher (x86_64 → Rosetta, cf. §4.3 preuve macOS 27.x), pzb, jq, sshpass, kerneldiff |
| `tools/img4lib/img4` | ✅ compilé localement : **arm64 natif** |
| `tools/devicetree-parse/` | ✅ compilé |
| `tools/dualra1n/binaries/Darwin/` | ✅ Kernel64Patcher, kairos, dtree_patcher… |
| `donors/checkra1n/` | ✅ DMG 0.12.4 téléchargé, SHA-256 vérifié, **découpé** : `ramdisk-files/` (patch_dyld.ios, payload, payload.dylib, sbin/launchd…), `overlay-files/` (binpack), `loader.app/` |
| `tools/bin/pydeps/` | ✅ progressbar2 4.7.1 + typing_extensions installés par setup.py |

**Venv du patcher créé et validé** (lecture seule, sans tel) :
```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # → capstone 5.0.9 (wheel cp315 dispo : le « risque capstone » est LEVÉ)
.venv/bin/python n56patcher.py list --target n61-ios13               # ✅ imprime la sélection de patches complète
.venv/bin/python n56patcher.py all --target n61-ios13 --workdir build/n61-current --dry-run
   # ✅ exit 0 : ramdisk → extract-im4m → volumes → rootfs → patch-rootfs, « Dry run: skipping device transmission »
```
La chaîne Python (capstone, targets, patch registry) fonctionne de bout en bout sans téléphone et sans écriture (le dry-run ne transmet rien au device, docs/N61.md:110-113). numpy 2.5.5 importe aussi sur 3.15 (utile pour refract, qui épinglera sa propre version via ses pydeps si on y passe).

---

## Résumé (10 lignes max)

1. **GO : hôte = le Mac Apple Silicon natif.** Tout l'écosystème refract/n61-patcher cible macOS+Xcode ; gaster y est arm64 natif, usbmuxd tourne, Xcode 27.2 + SDKs OK, 21 Go libres, réseau OK.
2. **gaster compilé et vérifié** (fork hoolock == upstream verygenericname sur les valeurs A8) : binaire universel, `pwn` = mode checkm8, **T7000 présent** (SRTG iBoot-1992.0.0.1.19 → cpid 0x7000, gaster.c:598-601) et **DFU 05ac:1227 matché** (gaster.c:33,40,1291).
3. **`gaster pwn` prouvé RAM-only** : le payload copie en SRAM, marque le serial `PWND:[gaster]` (variable RAM) et patche la vérif de signature d'iBoot **en mémoire** (`mov x0,#0` à 0x100007E98, payload_notA9.S:58-60). Zéro référence NAND/flash dans gaster.c.
4. **checkm8/A8 confirmé par sources** : A5→A11 (Wikipedia, The Apple Wiki CVE-2019-8900), dump réel iPhone 6 `CPID:7000 PWND:[checkm8]` (King). Nuance : ipwndfu master n'a pas la config 0x7000 — le support A8 vit dans gaster.
5. **checkra1n 0.12.4 n'est jamais exécuté** : `fetch_checkra1n.py` découpe le userland dans le binaire du DMG épinglé (launchd, dyld, binpack) ; le boot passe par gaster + irecovery. Rosetta 2 : hors sujet (et de toute façon fonctionnel, preuve orchard #33 sur macOS 27.x).
6. **VM UTM déconseillée, sourcé** : palera1n « will not work in VirtualBox, VMware or any VM that doesn't support PCI passthrough » + cfw.guide + échec timing WSL2 (chark8). checkm8 = timing USB asynchrone + ré-énumérations → pile émulée = échecs aléatoires.
7. **PS5 hors-jeu** : SSH timeout (192.168.1.18:22). Si elle revient, `uname -a` tranchera, mais elle n'apporte rien. **Plan B = Surface Go en Linux bare-metal** (x86_64, usbutils/libusb/py3.10+, `make libusb`) si un besoin Linux-natif Hoolock/Orchard émerge.
8. **Checklist jour 0 prête** (§6) : `system_profiler` 🟢 → `irecovery -q` 🟢 → `gaster pwn` 🔵 RAM-only → `grep PWND` 🟢 → `readmem 0x100000280` 🟢. Interdits du jour : saveenv/setenv, install/rootfs/all, deploy_checkra1n, tout IPSW 🔴.
9. **Outillage 100 % prêt** : `tools/setup.py` exécuté (exit 0) — SSHRD_Script cloné, gaster ET irecovery universels dans `Darwin/`, img4 arm64, donors/checkra1n découpé, dualra1n, pydeps ; venv créé, capstone 5.0.9 OK sur Python 3.15, `n56patcher.py all --dry-run` exit 0. **Seul manquant : un câble USB-A→Lighting.**
10. **Le téléphone n'a été touché par rien** : aucune commande de cette session n'a accédé à un appareil USB ; toutes les écritures sont restées dans `~/Documents/iphone6-chantier/`.
