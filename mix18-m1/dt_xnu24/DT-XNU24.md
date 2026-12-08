# dt.xnu22 → xnu24 — volumes de boot, rd=, rôles fstab (dérivation M1)

Toutes les adresses 22M84 sont **vérifiées byte-exact** par
`boot_volumes_18_sites.py` (17/17). Référence 16.6 : `ref16/boot_volumes.py`
(APFS 2142.140.9, base `__TEXT_EXEC` 0xfffffff006b2e000, hook fstab +0x8EEC4).

## 1. Sélection du disque racine (`rd=`) — INCHANGÉE

Le paysage de strings du chemin BSD `rootdev` est identique 16.6 → 18.6 :

| string | 16.6 (fichier) | 18.6 (fichier) |
|---|---|---|
| `rd\0rootdev\0` | 0x9103d | 0x9b17a |
| `root-matching` | présent | présent (même voisinage) |
| `rooting via boot-uuid from` | présent | présent (même voisinage) |

Le mécanisme du kernel 24 (`peminate...` → parsing `rd=`, matching rootdev,
boot-uuid fallback) est le même. **disk1sN** : aucun nom de volume n'est codé en
dur dans le kernel (le nommage `disk1sN` vient de la couche APFS/BSD au runtime) ;
la sélection du volume racine par rôle passe par `vol.fs_role` dans le fstab APFS,
inchangé dans son principe.

## 2. Rôles fstab (APFS) — même mécanique, fstab recompilé

L'unique site du kernel chargeant `vol.fs_role` (un seul adrp+add sur toute
l'image) est le lookup de rôle du fstab APFS recompilé. Comparaison :

| | 16.6 (base 0x6b2e000) | 18.6 (base 0x6a8f000) |
|---|---|---|
| adrp+add `vol.fs_role` | +0x8EEA0 | **+0xA6F88** |
| get_property (bl) | +0x296AC | **+0x41D4C** (0x6ad0d4c) |
| branchement erreur (cbnz) | +0x8ED9C | **+0xA6E98** |
| store fs_spec `[entrée,#0xe8]` | +0x8EEC0 (via madd x8,x26,#0xec,x22) | **+0xA6FA0** (entrée directe dans x28) |
| début chemin suivant (hook 16.6) | +0x8EEC4 `mov x0,x23` | **+0xA6FA4** `mov x0,x22` |
| nœud DT | x25 | **x27** |
| buffer rôle | [sp,#0x56] | **[sp,#0x36]** |

Deltas :
- le champ `fs_spec` de l'entrée fstab reste à **+0xe8** ;
- la constante de taille d'entrée (16.6 : `mov w8,#0xec` + `madd`) a disparu de
  ce site — le pointeur d'entrée est tenu dans x28 ; la fenêtre fstab complète
  est à re-mesurer en M2 (les hachages sha256 de région de boot_volumes.py ne
  s'appliquent plus : fstab, get_property, role_lookup recompilés) ;
- kext APFS 22M84 : stub mach-o @0x5b0c200, `__TEXT` 0x5b0c200/0x485fb,
  `__TEXT_EXEC` **0x6a8f000/0x1297cc**, `__DATA_CONST` 0x6f9f7c0,
  `__DATA` 0x7bae140.

## 3. Patch de test (M2 — pas trivial, mécanisme documenté)

Le hook 16.6 détournait l'adrp de `vol.fs_role` vers `vol.fs_spec` et
branchait sur un cave qui force la sélection explicite System→1 / Data→64.
En 18.6 le même détournement s'applique à **+0xA6F88** (adrp+add à réécrire),
le branchement d'erreur à recaler est **+0xA6F98** (cbnz), et le chemin
snprintf/fs_spec repart à **+0xA6FA4**. Le cave de 80 octets du 16.6 doit être
ré-alloué (méthode `allocate()` de sep_support) et les hachages de fenêtres
re-mesurés sur les régions 22M84 (`fstab` ≈ [+0xA6E00,+0xA7100),
`get_property` [+0x41D4C,+0x41E4C]). Aucune dérive sémantique : les mêmes
primitives (get_property vol.fs_role → u16 dans [sp,#0x36] → store +0xe8).

## 4. Vérifications

`python3 boot_volumes_18_sites.py ../kernels/kernel.22M84.j42d.raw` → 17/17 OK
(header stub APFS, fenêtre __TEXT_EXEC, adrp+add vol.fs_role, séquence complète
du lookup mot à mot, bl get_property, cbnz erreur, stores, strings BSD).
