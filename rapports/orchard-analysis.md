# OrchardLinux/orchard — analyse profonde (voie Linux pour l'iPhone 6 / n61)

Analyse faite sur le checkout local `/Users/tao/Documents/iphone6-chantier/repos/orchard` (HEAD `c419722a`, 2026-12-08, == origin/main au moment du clone), + API GitHub authentifiée (gh, compte TaoEffects) le 2026-12-08. Aucun téléphone touché, aucun firmware Apple téléchargé, rien modifié hors ce fichier.

---

## 1. Ce qu'est le projet

**Orchard = la couche « données + recettes » d'un écosystème complet Linux pour iDevices A5→A13.** Le repo `orchard` lui-même ne contient **ni kernel ni bootloader** : ce sont des descripteurs (`devices/*/device.toml`, `chips/*.toml`), des configs kernel (`kernel/configs/`), des recettes de firmware (`devices/*/firmware.json`), des méthodes de boot (`methods.toml`, `routes.toml`) et des « producers » Python que pilote la commande `orchard`.

Architecture en repos (org [OrchardLinux](https://github.com/OrchardLinux), 16 repos listés via `gh api orgs/OrchardLinux/repos`) :

| Repo | Rôle | Preuve |
|---|---|---|
| `orchard` (250★) | données/périphs + producers | README.md:8 « device descriptions, kernel configuration, Pongo patches, firmware recipes, the recovery and device runtime, and the build recipes » |
| `linux` | kernel : **upstream torvalds v7.3-rc1** + couches Apple | `kernel/sources.toml` : base `cee9395…` v7.3-rc1 ; branches `main` (A9+, 16K pages) et `armv7` (A5–A6X) |
| `m1n1` | bootloader : **fork d'AsahiLinux/m1n1** + travail A7–A11 de Nick Chan (HoolockLinux) | `boot/m1n1/README.md` |
| `mesa` | **upstream Mesa + driver PowerVR (`src/imagination`) étendu aux GPU Apple** | description du repo : « upstream Mesa + the PowerVR (src/imagination) driver for Apple's GPUs » |
| `tools` | la commande `orchard` (Rust) : build/run/launch/install | README.md:12-14 |
| `omarchy-a` (340★) | distro : Arch Linux ARM + desktop Omarchy A (Omarchy adapté tactile) | README omarchy-a |
| `minimal-linux` | distro Alpine minimale (sans desktop ni systemd) | README minimal-linux |
| `packages` | builds pacman des paquets (Mesa, wlroots, Labwc…) | description repo |
| `resize-apfs` | réduction de la partition APFS iOS depuis un jailbreak (palera1n/checkra1n/Dopamine/Amethyst) | description repo |
| `omaweb` | **navigateur ultra-léger pour appareils ≤1 Go de RAM** (Qt + WPE WebKit) | README omaweb |
| `gpu`, `gaster`, `cli`, `omactivity`, `folio`, `camera`, `orchardlinux.org`, fork `Dopamine` | support / outillage | — |

**Filiation des sources** (README.md « Credits » + `kernel/sources.toml`) : le socle kernel A7–A11 vient de **HoolockLinux (Nick Chan)** (« the A7 to A11 kernel work our kernel is based on, and remote_boot »), le 32-bit A5 + la route A12 + l'iPhone 11 de **Project Cascadia (rzxvx)**, l'A13 de yhavry, l'A10 de Pauli1Go, l'A12 XS/XR de badapple ; m1n1 et les drivers Apple d'**Asahi Linux** ; premier Linux sur A10 = Project Sandcastle (Corellium) ; entrée par **palera1n/checkra1n (checkm8 + PongoOS)** ; app iOS-side via **Dopamine** et **Amethyst**. L'org [HoolockLinux](https://github.com/HoolockLinux) existe bien (repos `linux` 63★, `m1n1` 38★, `docs` 205★, `hBootPatcher`/`iboot_tracer` = patchers iBoot, `remote_boot`, `gaster`) mais son kernel n'est plus poussé que depuis 2026-09 : **le travail a migré dans OrchardLinux/linux**, où orchard l'a importé (« status: integrated », `kernel/sources.toml`, source `hoolock`).

**La commande `orchard`** : un binaire Rust (repo `tools`) qui build (`orchard build --device n61`), boote en RAM (`orchard run`), installe sur stockage (`orchard install`), relance un système installé (`orchard launch`), et administre (`shell`, `exec`, `push/pull` en USB ou Wi-Fi, `doctor`, `devices`, `cache`). Les builds passent par Podman ; les composants (kernel, m1n1, Pongo, initramfs, rootfs, image) sont des « producers » versionnés (`producers/`, `producers/contract.toml`).

---

## 2. Architecture boot

Chaîne pour A8/n61 (`devices/n61/device.toml:17` method `checkm8-pongo` ; `routes.toml`) :

```text
iPhone en DFU (bouton Home+câble,Apple USB-C→Lightning non supporté)
  → checkm8 (exploit bootrom, entrées : palera1n ou checkra1n)
     → PongoOS (image Pongo épinglée ; ex. celle de palera1n 2.4, SHA-256 dans docs/n61-bringup.md)
        → m1n1 (fork Asahi + Nick Chan A7–A11 ; commit épinglé dans boot/m1n1/upstream.lock)
           → Linux 7.3-rc1-orchard-apple-4k + DTB t7000-n61 (pages de 4 Ko)
```

- **Tethered à vie** : chaque démarrage à froid exige un ordinateur pour entrer en DFU et envoyer Pongo + m1n1 (README.md:60 : « The host sends only Pongo and m1n1; m1n1 reads the boot entries from the device's boot partition »). Après ça, m1n1 boote seul l'entrée BLS par défaut depuis une partition FAT32 XbootLDR (`docs/boot-contract.md`). Aucune solution autonome n'existe (checkm8 = bootrom, rien de persistant).
- **Installation** : un recovery Linux boote en RAM (Pongo reçoit payload = m1n1 + kernel + initramfs), réduit l'APFS iOS avec les outils Apple via l'accès jailbreak (`resize-apfs` ; routes d'accès pour iOS 12.x : checkra1n 12.0–14.8.1 ou Amethyst 12.0–13.7, `routes.toml [access.*]`), écrit partition boot + root (`docs/install-protocol.md`, `omarchy-a/docs/how-it-works.md`).
- **Plateforme kernel** `apple-4k` = A7/A8/A8X en ARM64 **pages 4 KiB** (pas de granule 16K sur ces SoC, `kernel/configs/apple-4k/README.md`) ; A9+ = `apple-16k` (16 KiB) ; A5–A6X = `apple-armv7` (Linux 6.12, route iBSS/iBEC patchés + m1n1 32 bits, `methods.toml ["ibss-m1n1"]`).
- **Firmwares** : zéro octet Apple dans le repo (README.md:106-108). Chaque appareil a une recette `firmware.json` qui pointe sur **l'IPSW épinglé de la board** (n61 : iOS 12.5.1 build 16H22, URL CDN Apple, 3 036 811 777 octets) ; le CLI lit l'IPSW **par requêtes HTTP range** sans le télécharger entier (`docs/firmware-recipes.md`), produit des fichiers sous `lib/firmware/` avec SHA-256 épinglés. Pour le n61 (`devices/n61/firmware.json`) : touch `n61-fwstart.z2fw`, **GPU `gfx-t7000.bin` + `gfx-t7000-border.bin`**, `t7000-smartio.bin`, Wi-Fi `brcmfmac4345-pcie.*` (trx/clm_blob/txcap/NVRAM « tempranillo »), Bluetooth `BCM.apple,n61-{MUR,TDK,USI}.hcd`, ISP caméra `isp-s5l8960x.bin`. Calibration et MAC sont copiés de l'ADT de l'appareil par m1n1 au boot, jamais dans des fichiers publics.

---

## 3. Support par matériel (généré depuis `docs/compatibility.md`, produit par `tools/catalog/generate matrix`)

Légende : ✅ vu marcher · 🤔 devrait marcher (driver là, pas testé sur cette board) · ❌ pas encore · – pas de tel matériel.

| Appareil (A8 focus) | Installs | GPU | Touch | Wi-Fi | BT | Son | Charge | Sleep | Testeurs (device.toml) |
|---|---|---|---|---|---|---|---|---|---|
| **iPhone 6 (n61)** | 🤔 | 🤔 | ✅ | ✅ | 🤔 | 🤔 | ✅ | 🤔 | amethyst-oak, jeroentrappers, tcballard (+PR #659 Yojx21) |
| iPhone 6 Plus (n56) | ✅ | 🤔 | ✅ | ✅ | 🤔 | ✅ | ✅ | 🤔 | treynaer |
| iPad mini 4 Wi-Fi (j96) | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | tcballard |
| iPad mini 4 Cell (j97) | ✅ | 🤔 | ✅ | ✅ | ❌ | ❌ | ✅ | 🤔 | kiteeiichi074 |
| iPod touch 6 (n102) | ✅ | ✅ | ✅ | ✅ | 🤔 | ❌ | ✅ | ✅ | brkosebay |
| iPad Air 2 (j81, A8X) | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ricktav, mattonik |
| **Apple TV HD (J42d)** | **absent du catalogue** (0 mention de `j42d`/`AppleTV5,3` dans tout le repo) | | | | | | | | |

Au-delà de l'A8 (extrait, matrice complète dans `docs/compatibility.md`) : installé+fonctionnel sur A7 (iPad Air, mini 2/3, iPhone 5s), A8X (Air 2), A9 (iPad 5, 6s/6s+, SE), A10 (iPad 6/7, iPhone 7/7+), A10X (iPad Pro 10.5″/2 12.9″ — **Firefox lit YouTube 1080p60 avec son**, `docs/devices/j207.md`), A11 (iPhone 8/8+/X — GPU ❌, son ❌ sur la plupart), A12 (XR, XS Max installés, **YouTube 15+ min avec son**, `docs/devices/n841.md`), A13 (boote via custom-dfu-recovery mais quasi tout ❌). « Not working on any device yet: Touch ID. » (compatibility.md:89).

### Le n61 précisément (`devices/n61/device.toml`, états datés + sourcés)

| Feature | État au checkout | Détail / preuve |
|---|---|---|
| Display | ✅ working | console visible, 750×1334 `apple-adbe DSI-1` (RAM hardware-check 2026-11-28) — ligne 33 |
| Backlight | ✅ working | `20e200010.backlight` 511/2047↔1545/2047 (2026-11-28) — ligne 34 |
| GPU desktop | 🤔 untested | « GPU driver, Vulkan and GPU buffers on the display pass here (jeroentrappers, #196); the desktop itself not yet run on the GPU » — ligne 36 |
| Touch | ✅ working | evdev taps/swipes en minimal-boot ; driver `apple_z2`, fw `z2fw` de l'IPSW — ligne 37 |
| Storage read | ✅ working | ANS1 `asp0n1` 64 Go, 1 Gio lu en 3 s, read-only (2026-11-28) — ligne 43 |
| Storage write | 🤔 untested | « Same ANS1 and asp driver as the N102 » (qui installe) — ligne 44 |
| Wi-Fi | ✅ working | BCM4345/5 « tempranillo » : fw charge, scan 13 réseaux, WPA2+DHCP+ping 0 % loss (2026-11-28) — ligne 45 |
| Bluetooth | 🤔 untested | hci0 binde, charge `BCM.apple,n61-TDK.hcd` ; pairing non testé — ligne 46 |
| Batterie | ✅ working | bq27540 sur HDQ derrière le mux SN2400 (linux#18) — ligne 49 |
| Charge | ✅ working | SN2400 : 500 mA sur port hôte Linux (linux#18) — ligne 50 |
| USB serial / USB net | ✅ / ✅ | usb0 172.16.42.1/30 en hardware-check — lignes 54-55 |
| Haut-parleur | 🤔 untested → **✅ en attente de merge** | même chemin CS35L19 que le N56 (`t7000-6.dtsi`, calib du DT n61, linux#199) — ligne 57 ; **PR ouverte #659 : mesuré 48 kHz 2ch S16_LE, 33.7 dB SNR** |
| Micro | 🤔 → **✅ PR #659** | CS42L67 via MCA0 — ligne 58 |
| Caméras | 🤔 untested | 720p NV12 streamé (avant rework), driver `t8010_isp` partagé — ligne 59 |
| **H.265 matériel** | ❌ missing | **« no driver binds »** (docs/devices/n61.md) — pas de décodeur vidéo hardware qui binde sur A8 |
| Suspend/Resume | 🤔 untested | **PR #659 : s2idle réel ~68 s, réveil bouton, Wi-Fi/asp0n1 reviennent** |
| Accéléro/gyro (rotation) | ❌ | pas de driver — matrice « Rotation ❌ » |
| Cellulaire, Touch ID | ❌ / ❌ | — |

Le GPU A8 en détail (PR [OrchardLinux/orchard#196](https://github.com/OrchardLinux/orchard/pull/196), brkosebay, board testée = iPod touch 6) : `CONFIG_DRM_POWERVR=m` + `CONFIG_DRM_POWERVR_APPLE=y` dans `kernel/configs/apple-4k/config:4059-4060` (driver powervr d'upstream + colle Apple) ; Vulkan 1.2 via Mesa powervr, GLES 3.1 via Zink ; vkmark 842@256×256, **332@750×1334** (résolution native du n61) ; glmark2 611/311 ; soak 514k jobs sans faute ; **desktop Omarchy A installé sur iPod touch 6 avec Labwc composité sur GPU via Zink**. « The GPU enabled on the iPad mini 4 (J96, J97) and the iPhone 6 and 6 Plus (N61, N56). Same SoC and GPU, but not run there yet » — puis commit `02d08561` (2026-11-24) : « **A8 GPU passes on the iPad mini 4 and iPhone 6** ». C'est pour ça que la matrice dit GPU 🤔 sur n61 : les tests GPU passent sur le téléphone, le desktop-on-GPU n'y a pas encore tourné.

---

## 4. Ce qui marche VRAIMENT vs les claims (croisement README / code / issues)

C'est un projet **rarement mensonger** : la matrice est générée depuis les device.toml qui exigent une preuve datée par feature (« seen working on this board »), avec crédit nommé du testeur et référence d'issue, et l'outil signale lui-même les incohérences (section « Where feature states and drivers disagree » dans `docs/devices/n61.md` : « Speakers: should work, but no driver binds », etc. — le check « driver binds » du catalogue ne voit pas les noeuds audio derrière MCA/SmartIO, mais l'audio a été validé sur n56 avec pw-play/pw-record, linux#199).

Points d'attention trouvés :

1. **« Installs: yes » (docs/devices/n61.md) vs 🤔 dans la matrice** : deux sémantiques différentes. `can_install()` (`tools/catalog/generate:478`) = kernel + méthode de boot + recette fw + storage inscriptible → oui. La colonne « Installs » de la matrice = symbole de `storage_write` (untested sur n61 → 🤔). Donc « installable en théorie, pas vérifié sur n61 ».
2. **`docs/n61-bringup.md` est périmé sur deux points** : il dit « Installation is disabled » et verrouille le storage (« Repair and test these paths before any read ») — daté du 2026-10-29. Depuis : storage_read prouvé (commit `77f128b9`, 2026-11-28), Wi-Fi prouvé le même jour, l'installateur existe (un utilisateur a **réellement installé Omarchy A sur un iPhone 6**, issue [#593](https://github.com/OrchardLinux/orchard/issues/593), 2026-12-05), mais un autre utilisateur a échoué à l'install ([#514](https://github.com/OrchardLinux/orchard/issues/514) : DFU puis déconnexion, « The phone never restarts »). Le README d'omarchy-a liste « Installed and running on … iPhone 6 Plus … » — **sans l'iPhone 6**.
3. **README.md:34 « Every device in that table runs the full Omarchy A desktop »** : pour n61, la preuve existe mais datée et dégradée — desktop Arch+Omarchy atteint **en NFS sur deux boots tethered** (docs/n61-bringup.md, 2026-10-29, « Systemd reported zero failed units », tactile OK, clavier on-screen utilisé) — pas depuis le stockage interne, et en rendu CPU (GPU desktop non testé). La phrase est vraie au sens « ça boote le desktop », pas « c'est utilisable au quotidien ».
4. **GPU 3D ≠ accélération complète** : sur j81 (A8X), le GPU boote, fait compute/géométrie/fragment, mais « Mesa's A8 backend refuses some fragment shaders, so the desktop does not draw on the GPU yet » (`devices/j81/device.toml`). Sur A8 phone (GX6450), le desktop sur GPU marche (j96, n102) mais l'issue ouverte [#454](https://github.com/OrchardLinux/orchard/issues/454) « A8–A10 GPU: find and fix why jobs hang the GPU in the first place » rappelle que ça reste fragile.
5. **Retour utilisateur réel n61** ([#593](https://github.com/OrchardLinux/orchard/issues/593), 2026-12-05) : install réussie mais « **Firefox just crashes directly after open**, and when I tried to shut down, it just showed a black screen but didn't power off ». Réponse d'un contributeur : contournements GSK_RENDERER=cairo + gst-plugins-good connus sur iPhone 6s A9 (#305). Donc : le browser sur n61 **ne marche pas aujourd'hui**.
6. **16 Go = bloqué** : [#575](https://github.com/OrchardLinux/orchard/issues/575) (iPhone 6 Plus 16 Go, iOS 12.5.8) : Omarchy A exige ≥10 Go libres, l'installeur n'en trouve que 8. Si l'iPhone 6 de Tao fait 16 Go → Omarchy A impossible pour l'instant (minimal-linux = plan B, mais orienté iPad 6).
7. **Consommation** : standby ~8-12 %/h en s2idle sur A9/A7 (commentaires li0nic dans #513/#463) — c'est un appareil « près d'un ordinateur », pas un téléphone de poche autonome.
8. Ce qui est **honnête et vérifiable** : chaque feature « working » du n61 a une date, un testeur et un hash d'artefact (bringup doc), la matrice est générée (pas éditable à la main, `docs/compatibility.md:3`), les SHA des firmwares sont épinglés, et le changement « device data must always match the code » est une règle du repo (AGENTS.md).

**postmarketOS en comparaison** : le port `apple-iphone6` existe dans pmOS (pmbootstrap propose le modèle, wiki « Apple iPhone 6 (apple-iphone6) »), mais c'est la lignée konradybcio/SoMainline d'avant Orchard : kernel `linux-apple` + Pongo compilé maison + **netboot uniquement** ; le témoignage ivonblog (2024-06-03, testé sur iPod touch 6 A8) décrit kernel panic au boot, « almost every hardware feature has an X next to it », pas de driver tactile (contrôle souris/clavier obligatoire), et conclut « this is not practical ». Orchard (2026) a 2-3 générations d'avance sur ce matériel : tactile, Wi-Fi, audio (n56/#659), GPU Mesa/Vulkan, storage, install sur disque, 60+ boards cataloguées. Orchard n'est pas du pmOS (Arch/Alpine maison), et le wiki pmOS n'est pas consultable aujourd'hui (access denied) pour vérifier une éventuelle mise à jour récente — mais aucun lien Orchard↔pmOS n'apparaît nulle part.

---

## 5. Histoire et vitalité

- **Naissance** : le repo public démarre le **2026-10-25** (« Publish standalone repository and native CI builds », premiers commits) ; avant, le travail vivait dans un mono-repo (tags internes `kernel-patches-final`, `m1n1-patches-final` ; les couches kernel existaient en patchs « until November 2026 » — AGENTS.md/kernel/README.md). Le socle (HoolockLinux/Nick Chan) est lui bien plus ancien (HoolockLinux/linux poussé jusqu'à 2026-09).
- **Volume** : **2168 commits en ~6 semaines** (353 en oct. partiel, 1240 en nov., 575 en déc. au 08). Auteur principal : **Henrik Klee (1604 commits)**, puis brkosebay (150, Mesa/GPU A8-A9), ricktav (108, A7 GPU/audio). ~30 testeurs externes crédités device par device.
- **Releases** : v0.3.3 → v0.3.24, soit **24 releases en ~5 semaines** (v0.3.10 le 2026-11-27, v0.3.24 le 2026-12-05) ; omarchy-a publie des **nightly quotidiens** (nightly-20261207…).
- **Issues/PRs** (au 2026-12-08) : **74 issues ouvertes, 5 PRs ouvertes, 56 fermées** ; dernières issues du jour : #660 (iPad Air Pongo timeout), #654 (USB host A12), #651 (XS Max test report), #639 (A10X GPU desktop OK nightly), #626 (validation indépendante j71s), #625 (iPhone 8 test report). Les gens **bootent vraiment** : installés confirmés par des tiers sur iPad Air, mini 2/3/4, Air 2, 5, 6, 7, Pro 10.5″/2 12.9″, iPhone 5s, 6 Plus, 6s/6s+/SE, 7/7+, 8/8+/X, XR, XS Max.
- **Timeline n61** (git log -- devices/n61) : 2026-11-21 GPU activé sur n61 ; **2026-11-24 GPU passe sur l'iPhone 6** + storage/Wi-Fi/BT décrits ; 2026-11-28 hardware-check complet (batterie/charge/USB net) ; 2026-12-07 kernel audio iPhone 6 pris (`bdee0d76`) ; **2026-12-07/08 PR #659** (Yojx21) : screen off, boutons, charge contrôlée, **audio mesuré**, caméras, **suspend/resume s2idle** vérifiés sur N61AP en RAM boot. Le n61 est un appareil **en cours de montée en gamme très rapide**, porté par le même SoC que l'iPod touch 6 (GPU) et le même dtsi que le 6 Plus (audio/storage/install).

---

## 6. Verdict pour le critère final (YouTube + YouTube Music, Wi-Fi + audio + accélération graphique) sur n61

**Ce qui est déjà prouvé sur le n61 lui-même** : Wi-Fi complet (scan/WPA2/DHCP/ping), display+backlight+tactile, USB serial+réseau, batterie/charge, storage en lecture ; audio haut-parleur+micro mesuré 48 kHz (PR #659, en attente de merge) ; GPU : probe+Vulkan+buffers OK sur le téléphone, desktop-on-GPU pas encore essayé dessus.
**Ce qui est prouvé sur le même silicium (A8/GX6450)** : desktop GPU complet (Labwc sur Zink/Vulkan) sur iPod touch 6 et iPad mini 4 ; Firefox GPU/WebRender cité nommément pour « iPod touch 6, iPhone 6 and 6 Plus and iPad mini 4 » (CHANGELOG, section Mesa) ; audio PipeWire sur iPhone 6 Plus ; install + storage write sur n56/n102.

**Ce qui manque, concrètement, pour le critère :**

1. **Navigateur** : Firefox **crashe à l'ouverture sur n61 aujourd'hui** (#593, ouvert). Contournement probable (rendu cairo logiciel) connu sur A9. L'alternative désignée pour 1 Go de RAM, **omaweb (WPE WebKit), n'a encore jamais tourné sur un appareil** (« State: … Not yet tried on a device » — README omaweb). Le README d'omaweb dit cash : sur les appareils ≤1 Go, « **Firefox is too heavy to be usable** ». L'iPhone 6 = 1 Go.
2. **Décodage vidéo matériel : NÉANT sur A8.** `video_decode_hevc = "missing"`, « no driver binds » ; H.264 non plus (le driver `apple-vxd` ne binde pas sur A8 ; sur A7 le VXD est génération H.264 vxd-version 4, sur A9/A10 il fait H.264+HEVC — A8 jamais amené). Tout YouTube sera **décodé logiciel sur 2× Typhoon 1.4 GHz**. Ordre de grandeur : l'A9 (2×1.85 GHz) tient 14→20 fps sur les pages lourdes YouTube (compositing, pas décodage) ; l'A10X fait 1080p60 fluide. Sur n61 : **360p/480p logiciel = plausible ; 720p+ = non**. Amener le VXD A8 en H.264 est un vrai projet kernel (précédent : topic 12 du j71t, driver stateless MSVDX déjà écrit pour A9+) — possible, mais **aucune promesse nulle part dans le repo**.
3. **GPU desktop sur n61** : un test à lancer (même driver/firmware que j96/n102 où ça marche) ; à priori faible risque, pas fait.
4. **Installabilité n61** : 1 succès réel (#593) + 1 échec réel (#514) ; storage_write non vérifié sur la board (vérifié sur n56/n102) ; **16 Go = exclu** (min 10 Go libres, #575) — dépend du modèle de Tao.
5. **Tethered à vie** : chaque allumage = ordinateur + DFU + palera1n. Consommation standby ~10 %/h. C'est un hack labo qui avance vite, pas un quotidien.
6. **YouTube Music** : = audio en streaming dans un browser. Une fois le navigateur stabilisé, tous les ingrédients sont là (Wi-Fi ✅, speaker ✅ mesuré, PipeWire OK sur n56). **YTM est le critère le plus atteignable ; la vidéo YouTube ne le sera qu'en basse résolution logicielle.**

**Verdict global** : la voie Orchard/n61 est **la voie Linux sérieuse** pour l'iPhone 6 (postmarketOS est 2 ans derrière sur ce hardware ; l'écosystème Orchard est vivant, rapide, honnête et le n61 monte en features semaine par semaine). Pour le critère final « YouTube + YouTube Music avec Wi-Fi, audio et accélération graphique » : **non rempli aujourd'hui sur n61** (navigateur cassé, pas de décodeur vidéo hardware, desktop GPU non testé), **remplissable à ~60-70 % en semaines** (audio ✅, YTM probable, YouTube 360-480p logicielle probable après fix Firefox), **le 1080p fluide restant hors d'atteinte** sans bring-up du VXD A8. À la vitesse du projet (audio n61 kernel merged le 07/12, PR #659 en vol), la fenêtre est courte — mais l'appareil restera tethered et gourmand en veille.

---

## 7. Ce qu'il faudrait faire concrètement pour tenter (sans rien casser)

Pré-requis matériels : un Mac/Linux, un câble Lightning **non** USB-C→Lightning officiel (explicitement non supporté, README omarchy-a), iOS 12.5.x conservé sur le téléphone, Home button fonctionnel (sinon voir #414), **idéal ≥32 Go** (16 Go → passer par minimal-linux ou attendre).

1. **RAM boot d'abord, zéro risque** : installer la commande (`curl …/tools/install.sh | sh`), cloner orchard, `orchard doctor`, DFU, puis `orchard run examples/minimal-boot --device n61` → console série USB sur l'écran du téléphone. Rien n'est écrit sur le stockage ; RAM only.
2. **hardware-check** (`examples/hardware-check`) : reconfirmer Wi-Fi (scan/WPA2/DHCP), storage read, batterie/charge sur SA machine — c'est le protocole du projet et ce que documentent les PR.
3. **Test GPU** : `examples/ipod-gpu-drm` (« a RAM test payload for **any A8 board** », PR #196) → vérifier probe/Vulkan/vkmark sur le GX6450 du n61.
4. **Audio** : recompiler avec le kernel qui contient l'audio iPhone 6 (pris le 2026-12-07, commit `bdee0d76`) + suivre/merger PR #659 → `pw-play`/`pw-record` 48 kHz. Si ça sonne : **YouTube Music est à portée de browser**.
5. **Browser** : sur le desktop (RAM NFS ou installé), lancer Firefox en terminal (`firefox 2>&1 | tail -40`, protocole de #593), essayer `GSK_RENDERER=cairo` (+ gst-plugins-good, workaround #305) ; si Firefox trop lourd en 1 Go, tester le paquet **omaweb** (WPE WebKit, vidéos après tap).
6. **Install** : `orchard install` (omarchy-a release) **seulement après** backup — connaître les pièges connus : split APFS via jailbreak (#593 « manual jailbreak » nécessaire), 0 GB spariés sur iOS 12.5.5 (#450), DFU loop (#514), min 10 Go (#575). Alternative sans desktop : minimal-linux (Alpine, tethered, expérimental hors iPad 6).
7. **YouTube test** : Firefox (ou omaweb) sur youtube.com, résolutions croissantes 144p→480p, mesurer fps/drop avec le GPU activé (Zink sur powervr) vs rendu cairo logiciel. Ne pas espérer le VXD : sur A8 aucun driver ne binde.
8. **Rendre la pareille** : le projet crédite chaque testeur dans la matrice ; PR #196 appelle explicitement des testeurs iPhone 6/6 Plus (« Testers wanted »). Un retour n61 audio/GPU/Firefox = valeur immédiate pour le projet (et les issues #593/#514/#575 sont les fils à tirer).

---

### Sources principales
- Repo local : `README.md`, `docs/compatibility.md` (matrice générée), `docs/n61-bringup.md`, `docs/devices/n61.md`, `devices/n61/device.toml`, `devices/n61/firmware.json`, `chips/t7000.toml`, `methods.toml`, `routes.toml`, `features.toml`, `kernel/sources.toml`, `kernel/configs/apple-4k/{README.md,config}`, `boot/m1n1/README.md`, `docs/firmware-recipes.md`, `CHANGELOG.md`, `git log` (c419722a, 2026-12-08).
- GitHub (gh, 2026-12-08) : [OrchardLinux/orchard#196](https://github.com/OrchardLinux/orchard/pull/196) (GPU A8, testé iPod touch 6, « Testers wanted »), [#659](https://github.com/OrchardLinux/orchard/pull/659) (n61 : audio mesuré, boutons, s2idle), [#593](https://github.com/OrchardLinux/orchard/issues/593) (n61 installé, Firefox crash), [#514](https://github.com/OrchardLinux/orchard/issues/514) (n61 install échoue), [#575](https://github.com/OrchardLinux/orchard/issues/575) (16 Go bloqués), [#454](https://github.com/OrchardLinux/orchard/issues/454) (GPU hangs A8-A10), orgs OrchardLinux (16 repos) et HoolockLinux (13 repos).
- Web : ivonblog.com « Installing Linux on an iPhone 6: Run postmarketOS Through a checkra1n Jailbreak » (2024-06-03) pour l'état du port pmOS apple-iphone6 ; wiki.postmarketos.org inaccessible (access denied) au 2026-12-08.
