# J3 — iOS 16.7.16 sur n61 : runbook + checklist (ladder refract)

Objectif : remplacer le 13.7 (s4/s6) par iOS 16.7.16 via refract + PR#24 corrigé.
Recette = celle prouvée sur n56 par refract (docs/n56/16.md) : kernel tvOS 16.6
J42d (Apple TV HD = A8) + userspace iPhone 8 Plus D21 16.7.16 (arm64 non-PAC)
+ drivers J96/N66 15.8.8 + matériaux natifs n61 (SEP 12.5.8, Mav10, B1 Wi-Fi,
tunings).

## État du conteneur AVANT install (constaté 2026-12-08 au matin)

| Slice | Nom | Rôle | Contenu | Destin |
|---|---|---|---|---|
| s1 | System | 0 | iOS 12.5.8 stock (SystemA) | **INTOUCHÉ** — rampe de sécurité |
| s2 | Data | 0x40 | DataA stock | intouché |
| s3 | Baseband Data | 0x80 | — | intouché |
| s4 | SystemB | 0x1 | **iOS 13.7 (J96)**, 6,9 Gio non compressés | **ÉCRASÉ par System16** |
| s5 | DataB | 0 | orphan (clé perdue, BAG1 régénéré, unmountable, 5 blocs) | **IGNORE** — ne pas toucher, ne pas monter |
| s6 | DataB | 0x40 | DataB 13.7 (chiffrée, systembag OK) | **ÉCRASÉE par Data16** |

Espace conteneur : 3 906 239 blocs de 4 Kio = 14,9 Gio. Libre ≈ 2,3 Gio.
Après écrasement s4/s6 + install 16 (~6,5 Gio avec decmpfs préservé) : reste ~2-3 Gio. OK.

## CHECKLIST S22 — à cocher AVANT toute écriture flash

1. [ ] **Valeurs exactes qui seront écrites** (source : revue PR#24 + code refract lu) :
   - newfs_apfs sur s4 (System16) et s6 (Data16) — rôles 0 à la création, assignés ensuite (s4→0x1, s6→0x40).
   - Stream rootfs D21 16.7.16 → s4 avec **decmpfs préservé** (types 4+9, sha256 readback par fichier — core/decmpfs.py).
   - Overlays + TrustCache + kernelcache tvOS 16.6 patché (KC + DT + iBSS/iBEC re-signés IM4M local).
   - Data16 chiffrée contre le **BAG1 actuel** (le même que la s6 de J2 — le SEP 12.5.8 vivant dans le ramdisk).
2. [ ] **Jamais écrit** : s1, s2, s3, s5 (l'orphan), le NOR LLB (sauf backup explicite du flow), l'effaceable hors keybags légitimes.
3. [ ] **IM4M** : refract re-extrait lui-même (extract-im4m, backup LLB inclus) — vérifier le log.
4. [ ] **SEP vivant** avant le stage volumes/systembag (leçon J2 : entrer en DFU depuis un état SEP reset ; si ping KO → power-cycle → retry, idempotent).
5. [ ] **Rollback documenté** : SystemA/iOS 12 bootable à tout moment (chain stock, s1 intact). Si s4/s6 doivent revenir en 13.7 : re-télécharger les IPSW 13.7 (supprimés ce matin) + re-run n61-patcher (patchs J2 déjà appliqués, dmgs à re-extraire). Coût : ~1h. Accepté.
6. [ ] **Le téléphone est DFU-able à tout instant** (combo Home+Power, récupérable à 100 %).

## Commandes prévues (séquence — à ajuster selon la revue)

```sh
cd ~/Documents/iphone6-chantier/repos/refract
# 1. DFU manuel (tel branché) puis :
REFRACT_DEVICE=n61 .venv/bin/python refract.py slots identify
# 2. créer le slot 16 sur s4/s6 (ÉCRASE le 13.7 — point de non-retour J2) :
sudo REFRACT_DEVICE=n61 .venv/bin/python refract.py all --system new:16 --slices 4/6 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j3-install.log
# 3. boot :
REFRACT_DEVICE=n61 .venv/bin/python refract.py boot --system 16-1 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j3-install.log
```

Points de vigilance (leçons J2 reportées) :
- `--slices 4/6` : à valider avec la revue (le comportement de refract sur des
  slices existantes ; l'orphan s5 ne doit faire mourir ni l'allocateur ni
  l'identity check).
- Le DT doit être le **n61 natif** (pas le n56 du squelette PR#24) — correctif
  attendu de la revue.
- cp -n BSD : refract a ses propres helpers — vérifié par la revue (tests).
- Premier boot : l'écran de config peut demander l'activation (J2 : passée).
  Touch ID : **si le module d'origine n'a jamais été remplacé, la doc n56/16.md
  dit qu'il marche sous 16** (pont Mesa adapté). Test prioritaire.

## Critère de succès J3

1. Boot jusqu'à l'écran d'accueil (SpringBoard) sur 16.7.16.
2. Wi-Fi + audio + tactile.
3. Touch ID (bonus, faisable d'après la doc n56).
4. App Store + dernière version compatible YouTube (16.x) → banc d'essai avant J4.

## Après J3

J4 = mix 18-class : kernel tvOS 18.2.1 J42d + userspace iPadOS 18.7.12
(dernier arm64 non-PAC) → critère YouTube/YTM réel (exigent ≥ 17).
Voir VERDICT-ios17.md §4.2 + rapports/critere-youtube-et-versions.md.

## J3-prep (matin 8 déc, hors téléphone) — état du build

**Validé hors matériel (build --system 16-1 en cours) :**
- init offline : kernel tvOS 16.6 J42d extrait (KernelCache 18,9 Mo + kernel.raw 38,6 Mo) ;
  DT natifs dérivés (ios15-19H422/n61 ✓ le fix DT de la revue fonctionne) ; dmgs D21 16.7.16
  extraits (OS 4,4 Go + cryptex 2,6 Go) ; packages jailbreak ✓.
- La chaîne de patchs kernel passée à ce stade : **kc.legacy_sep, kc.sks_rpc (pont SEP
  v1→v0), kc.sks_data, kc.art_wait, kc.strip_tv** ✓✓ — les shims SEP les plus risqués
  valident sur le kernel tvOS 16.6 pour n61. dt.xnu22 ✓ (volumes disk1sN).
- Slot 16-1 créé (s4/s6, Data chiffrée, rootless), IM4M copié de l'état n61-patcher.
- iBSS/iBEC/DT natifs copiés vers refract (extracted/n61ap_ios12/).

**Ratés du matin (résolus) :**
- IPSW supprimés trop tôt : le build lit des membres DANS les zips (transplants kext
  via zipfile) → D21 re-téléchargé. LEÇON : les IPSW restent nécessaires au build ET
  à l'install ; ne supprimer qu'après le dernier usage.
- Téléchargement relatif foireux (fichier dans ipsw/ipsw/ inexistant) → chemins absolus.
- hdiutil : 2 montages orphelins du init tué (le -9 du bash ne tue pas les enfants
  détachés — le python init a SURVÉCU et continuait de bosser; vérifier ps avant de
  relancer quoi que ce soit).

**Reste à passer au build (après retour du D21) :** port_lmbacklight (transplant
kext 8 Plus), hashstore_patch.adapt() branche N61 (self-checking — verdict au build),
puis compression + signature du KC, DT, TrustCache, boot pack complet.

## ★ J3-PREP TERMINÉ (8 déc, ~15h) — boot pack COMPILÉ HORS MATÉRIEL

**build/systems/16-1/** : boot_iBSS (182K), boot_iBEC (714K), boot_DT (134K),
**boot_KC 19 Mo** (kernel tvOS 16.6 J42d + les ~40 transforms), boot_TC (74K),
boot_logo, trustcache.ios16.raw, boot.json. Slot 16-1 : « 启动包 已构建 ».

**Chaîne validée offline (aucun téléphone touché) :**
- KC : boot_volumes, rtbuddy_legacy, **legacy_sep, sks_rpc (SEP v1→v0), sks_data,
  art_wait**, strip_tv, sandbox×4, usb_device, port_usb_functions, port_sn2400,
  port_lmbacklight, port_ipappender, **touch_personality (n61)**, port_panel,
  pmu_null, apfs_unenc, port_baseband, **wlan_4345 (branche N61)**, kc_expand,
  port_audio15 → compression + signature.
- Producteurs rootfs : dsc_resign **44 subcaches** 4K re-signés + cdhashes.txt ;
  lsd, motion, backboardd, activation, **thermal (classe tm+md5(N61) greffée,
  9036 fixups)**, **agx (1234 GOT réparés, double cdhash)**, oscar, **camera
  (H6ISP/HDR/SIS, 0 unresolved)** — 8 fichiers *.cdhashes dans le TC.
  bluetoothd : exige le SSH device → tournera au jour J (patch-rootfs), son
  cdhash entrera au build du jour J (idempotent).
- DT : chaîne xnu22 avec le DT natif n61 (130 324 o) + nœuds fs n66 ; fstab disk1s4/disk1s6.

**Leçons du jour (espace disque)** : les montages hdiutil RETIENNENT les fichiers
supprimés (rm → 0 octet libéré tant que non détaché ; détacher par /dev via
hdiutil info -plist, pas par grep de sortie texte). Extraire le dmg d'un IPSW,
consommer, puis supprimer le dmg — jamais tous les dmg en même temps sur un
disque de 460 Go à 97 %.

**Reste au jour J** (procédure : notes/J3-jourJ-procedure.md) : ramdisk+DFU#1 →
apfs_deletefs s4/s6 (SEP vivant) → identify → all --system 16-1 → DFU#2 → boot →
checklist 8 tests → optimisations (jetsam 130, coupes daemons, prune 1,45 Gio).

## Espace disque — résolu (8 déc 12:20)

- **Plan `--without camera` MORT** : le dmg J96 est requis par des patches non-excluables
  (thermal=core, launchd_cache, trustcache, bluetoothd, cache_derive) → pas de suppression possible.
- **Découverte flow** : `install()` = volumes() + rootfs() → checkpoints effacés → TOUS les patches
  rootfs re-jouent à l'install → les 4 kinds (os/j96/j42d/native) sont TOUS montés à patch-rootfs.
- **Action** : 3 dmgs PRÉ-EXTRAITS (os 087-86694-044=4723392522, j42d 096-56462-077=3612754508,
  natif 038-87263-058=2876408967) — tailles exactes vérifiées + mount testé (20H392/20M73/16H88).
  L'install n'extrait plus rien = un point de défaillance de moins en pleine procédure.
- **Zips supprimés** (re-téléchargeables, sha1 dans notes/zips-retires-manifest.md) :
  AppleTV5,3 (3,6G) + iPad TouchID (4,7G). Restent locaux : iPhone_4.7 (ramdisk/iBSS) + iPhone_5.5 (os).
- **État final : 6 Go libres**, 4 dmgs en cache/, cryptex (2,6G) dans derived/, dyld4k (3,1G) régénéré
  par dsc_resign à l'install (pas de delta net). Marge install ≈ 5-6 Go ✓.
- PS5 : hostname non résolu, non utilisée. Pas nécessaire (zips = firmware public re-downloadable).
