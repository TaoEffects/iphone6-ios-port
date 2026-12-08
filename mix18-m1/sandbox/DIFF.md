# Sandbox Darwin 24 — collections builtin/platform : j42d 18.6 ↔ ipad7c 18.7.12

M1 — diff + mécanisme de greffe. Tout ce qui suit est **vérifié byte-exact** par
`sandbox_18.py verify` (12/12 checks par kernel) : adresses des blobs, mots
adrp+add et movz/movk des loads, en-têtes 16 octets, paramètres platform.

## 1. Objets localisés

### j42d 22M84 (tvOS 18.6) — CIBLE
| objet | adresse | taille | load (adrp+add x2/x8) | size (movz+movk) |
|---|---|---|---|---|
| builtin B (principale) | 0x589ce80 | 0x84359 | 0x653b304 | 0x653b314 (w3) |
| builtin A (seconde)    | 0x5813fd0 | 0x888e6 | 0x653b70c | 0x653b71c (w3) |
| platform («System Policy») | 0x57f1fa0 | 0x22029 | 0x653b734 | 0x653b73c (w9) |

En-têtes : builtin B `00800b48c0030000 0000ec01 00000000`, builtin A
`00803078c014061b 2000d200 46000700`, platform `00004927c0070000 00000000 04000000`.

Init platform : struct @0x6e99000, q0 data @0x57f1db0 = (0x26, 0x1a8),
[x0+0x30] = 0x13bf0 (movz/movk @0x653b75c), compteur ops = 0x26 (38) @0x653b748.
Appels de load Darwin 24 : `x0=config, x1=nom, x2=blob, w3=taille, x4=callback`,
bl 0x654db14 / bl 0x654ccb4 (parse).

### ipad7c 22H390 (iPadOS 18.7.12) — DONNEUR
| objet | adresse | taille | load | size |
|---|---|---|---|---|
| builtin B | 0x5760db0 | 0xe7671 | 0x6a410c4 | 0x6a410d4 (w3) |
| builtin A | 0x56af270 | 0xb1576 | 0x6a414e0 | 0x6a414f0 (w3) |
| platform  | 0x568c5b0 | 0x22cb9 | 0x6a41508 | 0x6a41510 (w9) |

En-têtes : builtin B `0080e78ac0030000 00006b03 00000000`, builtin A
`00806e9fc018081d 21001a01 f7000c00`, platform `00009227c0070000 00000000 08000000`.
Init platform : struct @0x6f8a9a0, q0 @0x568c3b0 = (0x2e, 0x1b0),
[x0+0x30] = 0x13e40, ops = 0x2e (46).

## 2. Méthode de localisation (répétable)

1. ancre sémantique : la string ops `file-read-data` dans `__PRELINK_TEXT`
   (j42d 0x5922562, ipad7c 0x58498ab) borne la région const du kext Sandbox ;
2. scan de **tous** les couples adrp+add de `__TEXT_EXEC`/`__PLK_TEXT_EXEC`
   dont la cible est binaire (non-ascii) dans la fenêtre ;
3. calibration sur 16.6 20M73 (builtin 0x59f8670/0xa528c, second 0x5a9d900/0x25fa1,
   platform 0x59df730/0x188d9 — retrouvés exactement par la même méthode) ;
4. chaque blob est confirmé par son appel de chargement : le movz/movk adjacent
   donne la taille exacte, l'en-tête 16 octets fait office d'empreinte.

Darwin 24 vs 16.6 : le format des en-têtes a changé (`0080aebbb a0f0200` →
`00800b48 c0030000` pour builtin) mais la **structure des appels est identique**
(adrp+add blob + movz/movk taille). Deux collections builtin en 18.6 comme en 16.6.

## 3. Diff des contenus

| | j42d | ipad7c | delta |
|---|---|---|---|
| builtin B | 541 529 o | 947 825 o | iPadOS +75 % |
| builtin A | 559 334 o | 726 390 o | iPadOS +30 % |
| platform | 139 305 o | 142 521 o | iPadOS +3 216 o |

Cibles clés (occurrences des noms dans les blobs) :

| profil | j42d B+A | ipad7c B+A |
|---|---|---|
| **CommCenter** | 0 | 9 |
| **ptpd** | 0 | 7 |
| healthd | 4 | 19 |
| routined | 3 | 16 |
| nfcd | 4 | 12 |
| sleepd | 3 | 9 |
| WebKit.WebContent | 3 | 8 |

→ le kernel tvOS 18.6 n'a **aucun** profil CommCenter/ptpd : même défaut qu'en
16.6 (CommCenter RootDomainUserClient, ptpd IOUSBDeviceInterfaceUserClient
«failed MACF»), d'où la greffe des collections iPadOS. Le profile platform
iPadOS est légèrement plus grand (0x22cb9 vs 0x22029, +0x290) et a 8 ops de plus
(0x2e vs 0x26) — greffe recommandée aussi (16.6 : sandbox_platform).

## 4. Mécanisme de greffe (M2) — méthode sandbox_collection.py 16.6

Le load builtin ne prend que (adresse, taille) ; le blob est utilisé **en place**
(pas de copie par le loader). La greffe :
1. recopier `ipad7c.builtin_b.bin` (0xe7671) et `ipad7c.builtin_a.bin` (0xb1576)
   dans l'espace libéré du kernel j42d : les deux blobs tvOS morts après
   repointage (0x5813fd0..0x589c8b6 et 0x589ce80..0x59211d9, ≈ 0x10c000 + 0x84359
   contigus autour de la table ops @0x589c8b8 qu'il faudra déplacer ou contourner)
   suffisent largement (0xe7671+0xb1576 = 0x1986e7 > 0x10c000 → utiliser aussi
   une cave __PLK_TEXT_EXEC comme en 16.6) ;
2. réécrire l'adrp+add x2 @0x653b304 (builtin B) et @0x653b70c (builtin A) vers
   les nouvelles adresses, et les movz/movk w3 avec les tailles iPadOS ;
3. platform : recopier `ipad7c.platform.bin` (0x22cb9, tient dans le trou tvOS
   0x57f1fa0..0x57f41c9 - il fait 0x22029 → OK en place), réécrire l'adrp+add x8
   @0x653b734, le movz/movk w9 @0x653b73c, le compteur ops 0x26→0x2e
   @0x653b748, [x0+0x30] 0x13bf0→0x13e40 @0x653b75c, et la q0 data
   (0x26,0x1a8)→(0x2e,0x1b0) @0x57f1db0 ;
4. re-scanner le kernel patché (adrp+add + pointeurs 8 octets) pour confirmer
   qu'aucun autre code ne référence les blobs déplacés (méthode _references()
   de sandbox_collection.py).

Statut : mécanisme prêt, adresses toutes vérifiées ; l'implémentation du patch
elle-même est M2. Les noms de profils extraits (*.names.txt) sont heuristiques
(parser simpliste des enregistrements `00 80 0a`) — le diff par occurrences de
noms ciblés (tableau ci-dessus) est fiable, lui (grep byte-exact).

## 5. Fichiers

- `sandbox_18.py` — contrat + auto-test (verify) + extraction (extract)
- `j42d.builtin_{a,b}.bin`, `ipad7c.builtin_{a,b}.bin` — collections extraites
- `j42d.platform.bin`, `ipad7c.platform.bin` — profiles platform extraits
- `*.names.txt` — noms extraits (heuristique)
