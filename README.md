# iphone6-ios-port — iOS moderne sur un iPhone 6 (n61, A8/T7000)

Le téléphone : un **iPhone 6 classique** (iPhone7,2, A8/T7000, 16 Go), sorti de
trois ans de placard, acheté 12 €. Apple l'a plafonné à iOS 12.5.8.
Ce repo est le journal d'une mission : **casser ce plafond — ou prouver chaque
mur, sourcé**. Successeur spirituel de
[TaoEffects/s22-ios-port](https://github.com/TaoEffects/s22-ios-port) (XNU sur
Galaxy S22, terminé en brick OTP — la leçon « vérifier la valeur exacte avant
toute écriture irréversible » est appliquée ici à chaque étape).

## Statut

| Étape | Verdict |
|---|---|
| **J2 — iOS 13.7 sur le téléphone** | ✅ **BOOTÉ ET UTILISABLE** (2026-12-08, ~03h10) |
| Touch ID sous 13.7 | ❌ sepOS 12.5.8 vs userspace 13.7 — ABI d'une génération d'écart (limite physique du port) |
| **J3 — iOS 16.7.16 (en cours)** | 🔄 kernel tvOS 16.6 J42d (Apple TV HD, A8) + userspace iPhone 8 Plus D21 arm64 — la recette prouvée sur n56 par [refract](https://github.com/CelestialSayuki/refract), en cours d'adaptation sur n61 |
| J4 — mix 18-class (critère YouTube) | 📋 kernel tvOS 18.2.1 J42d + userspace iPadOS 18.7.12 → YT/YTM exigent ≥ iOS 17 |
| iOS 17+ littéral | ❌ mur PAC prouvé instruction par instruction (voir `VERDICT-ios17.md`) |

Ce qui marche sous 13.7 : écran, tactile, **Wi-Fi**, **audio** (les réglages
audio ont dû être ressuscités d'un IPSW — purgés de SystemA par le boot stock
post-effacement), **activation Apple passée**, App Store. Boot **tethered**
(chaîne envoyée depuis l'hôte à chaque démarrage ; sans hôte, le téléphone
revient sur iOS 12 stock — SystemA n'est jamais touché).

## La méthode

- Chaque mur est prouvé **au niveau instruction/dyld/ABI**, sourcé — pas à la vibes.
- Chaque écriture flash est précédée d'une vérification de la valeur exacte
  attendue, avec backup + readback (la checklist du S22).
- Tout est reproductible depuis ce repo : rapports, journaux jour par jour,
  scripts, diffs.

## Contenu

- `VERDICT-ios17.md` — le verdict complet round 1 : pourquoi iOS 17 littéral
  est un mur (PAC, 25 923 520 instructions PAC mesurées dans le cache dyld),
  et la voie qui gagne (transplantation kernel/userspace).
- `rapports/` — les recherches d'appui : preuves PAC mesurées, exigences de
  version YouTube/YTM (le vrai critère), analyse des écosystèmes refract /
  OrchardLinux / HoolockLinux, go/no-go de l'hôte.
- `journal/` — les logs jour par jour : J0 (go/no-go hôte), J1 (ramdisk SSH),
  J2 (l'install 13.7 complète, avec les 5 bugs tués en une nuit).
- `outils/s5-surgery.py` — chirurgie APFS documentée : retrait d'une entrée
  volume du NXSB (checksum Fletcher-64, backup, readback) pour remplacer une
  DataB dont la clé avait été rendue orpheline par la régénération du keybag
  BAG1.
- `patches/n61-patcher-j2-fixes.diff` — nos correctifs au
  [n61-patcher](https://github.com/tlfares/n61-patcher) (GPL-3.0) : tunings
  audio ressourcées d'IPSW, tolérance DataB s5/s6, fix du `cp -n` BSD qui
  sort 1 silencieusement, tests unitaires.
- `patches/pr24-n61-ios16.diff` — le squelette n61 iOS 16.7.16 (PR#24 de
  refract, gieminhh), notre point de départ pour J3.

## Avertissements

- Aucun firmware Apple dans ce repo, aucun identifiant d'appareil. Les IPSW se
  récupèrent depuis ipsw.me.
- Ce projet n'est pas affilié à Apple. Utilisez sur du matériel consommable :
  chaque écriture flash est un risque assumé.
- Le téléphone de labo a officiellement le droit de mourir (« au pire il est
  brick, osef ») — mais il est toujours vivant.

## Licences

Nos ajouts : GPL-3.0 (cohérent avec refract et n61-patcher dont ce travail
dérive).
