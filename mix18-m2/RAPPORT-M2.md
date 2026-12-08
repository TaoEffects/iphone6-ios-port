# RAPPORT M2 — patchs kernel FrankeniOS 18 (mix 22M84 j42d + iPadOS 18.7.12)

Mission mix18-M2 : porter sur le kernel tvOS 18.6 (22M84, Darwin 24, XNU 11417.140.69~6,
T7000) les mécanismes du port 16.6 qui tourne sur l'iPhone 6 (n61), aux adresses des
contrats M1. Tout M2 vit dans `mix18/m2/` ; aucune écriture ailleurs ; aucun contact
matériel.

**Livrable principal** : `m2/build18.py` produit en une commande le kernel patché
complet + son payload IM4P recompressé :

```
kernel patché : m2/build/kernel.22M84.patched.raw   (0x2984000 o = stock 0x2878000 + ext 0x10c000)
complzss      : m2/build/kc.full.lzss               (21 392 196 o, prêt pour img4 -R rkrn)
```

---

## 1. Ce qui est écrit (mix18/m2/)

| Fichier | Rôle |
|---|---|
| `k18.py` | Socle : Kernel Mach-O, `assemble` (cc aarch64), `branch/adrp_add_for/movz_movk_for/fix_call`, scan de caves zéro. Port autonome des sémantiques refract (macho.py/assembly.py) — M3 les remplacera. |
| `boot_volumes_18.py` | Hook fstab APFS : hook `0x6b35f9c` (ldrh rôle) → cave 17 instr. + `vol.fs_spec`, `IODTGetProperty`, 5 gardes sha256 (0x6b35f80/0x6ad0d4c/0x6b35ef0/0x6b35e98/0x6b35fa4). Code de cave encodé mot à mot, documenté. |
| `sep_endpoint_18.S` + `.py` | Init SPLIT SKS : hook `SKS_INIT 0x6600ccc` → cave `0x5beb4b0` (1158 o). Slots vtable manager (0x550/0x558/0x490/0x378/0xa0/0xb0/0x100/0x108), callback asynchrone `0x6600db0` (adrp+add), stubs d'échec (0x662597c/0x66259b4/0x6625998/0x66259e8), services 4K/16K via page_size `0x1ac`. wake/irq/services **dormants** en cave, non hookés (cf §4). |
| `sks_rpc_18.S` + `.py` | 8 hooks MODERN (ABI v1/v2/v3 18) vers la cave `0x5bee3f0` (2888 o) ; stubs → v0 natif (media_create 0x6628a4c, media_unwrap 0x6628e30, backup_rewrap 0x6627eec) ; 4 corps donor v0 (file_op/file_wrap/file_unwrap/sks61) copiés du kernel iOS 15.6 19H422 et relocalisés via `EXTERNALS` (8 cibles) ; `req_init_local` réimplémenté (zero 0x50, getter 18 `0x660c0f0`, champ +0x14). Table RPC 82 @0x6eb4188 **intacte** (hooks sur les fonctions, pas sur la table). |
| `lse_emul_18.S` + `.py` | Hook EL0 `0x7302020` → cave `0x5beb940` (896 o) : émulation LL/SC atomique (cmp w8,w20 magique, magic LSE), BACK `0x7302024`, DONE `0x7301f8c`, table copyio re-logée `0x5bebbb8..0x5bebcc0` (10 rangées natives + 1 LL/SC), 5 refs adrp+add repointées, panic-path `0x71889c8` non repointé (miroir 16.6). |
| `sandbox_18_graft.py` | Greffe CommCenter/ptpd : extension `__PRELINK_INFO` +0x10c000 (fs/vs), builtin B iPad (0x7e6c000, 947 825 o) + platform (0x7f53680, 142 521 o) depuis `sandbox/ipad7c.*.bin` ; repoint des loads (0x653b304+0x653b314, 0x653b734+0x653b73c), ops 0x653b748 (w8=#0x2e), param30 0x653b75c (0x13e40), q0 0x57f1db0 (0x2e,0x1b0). Builtin A tvOS intact. |
| `build18.py` | Chaîne : boot_volumes → sep → sks → lse → sandbox → garde strip (9 bundles REMOVE, 0 dépendant OSBundleLibraries) → écriture → mkcomplzss → append_watchtower → roundtrip. Rapport JSON complet. |
| `verify18.py` | Vérification byte-exact du kernel patché : 101 checks (cf §2). |
| `disas.py`, `explore/*.py` | Outillage d'exploration réutilisable. |

`strip_tv_18.py` (M1, racine mix18/) : verdict OK conservé ; la chaîne M2 intègre la
**garde** (build18.py:56-73) — le **peeling physique est M3** (2 refs contestées + walk
kalloc xnu24, cf §6).

## 2. Vérifications (commandes + sorties réelles)

Toutes sous le venv capstone : `repos/refract/.venv/bin/python`.

**Chaîne** — `python3 m2/build18.py` :
```
complzss: usize=43532288 csize=21359044 adler=4add7c02 -> m2/build/kc.lzss
append_watchtower: +32768 bytes -> m2/build/kc.full.lzss (total 21392196)
roundtrip OK (payload[:8] == "complzss" — 22M84 N'EST PAS bvx2)
```

**verify18** — `python3 m2/verify18.py` : **101/101 OK**, dont :
```
OK   macho.size        0x2878000 + 0x10c000 = 0x2984000
OK   diff.confined    4329 octets modifiés, tous dans 30 fenêtres déclarées
OK   sep.vtable_slots slots blr : [0xa0, 0xb0, 0x100, 0x108, 0x378, 0x490, 0x550, 0x558]
OK   sep.pre_input_bind  mov x27,x22 avant stub input-bind (0xAA1603FB)
OK   sks.donor.file_op.bytes    35 réécrits, 556 octets (aucun inattendu)
OK   sks.donor.file_op.targets  12 cibles 18 re-résolues (×4 corps)
OK   sks.rpc82.intact  82 entrées @0x6eb4188 intactes
OK   sks.hooks_at_contract_modern  8 sites = MODERN du contrat
OK   lse.table_native10  10 rangées copyio re-liées (cibles absolues inchangées)
OK   lse.table_ll_row    LL/SC cave (-0x1ac, -0x48, -0xc)
OK   sandbox.blob_b      947825 octets == ipad7c.builtin_b.bin
OK   sandbox.ptr_refs_stock  4 pointeurs stock hors-segment inchangés (trailers __LINKEDIT)
OK   strip.selection 9 / strip.dependents 0
```
Le test `diff.confined` (inédit M2, plus fort que tout check ponctuel) : chaque octet
différent du stock EST dans une fenêtre déclarée (hooks, caves, sites sandbox, refs LSE,
LC __PRELINK_INFO, extension) — zéro corruption au-delà des sites, y compris dans le
padding des segments.

**sanity_parse** — `python3 tools/sanity_parse.py` sur le kernel patché :
```
{"build": "22M84", "kexts": 166, "segments": [18 segments], "sks_present": true,
 "version": "Darwin Kernel Version 24.6.0 … xnu-11417.140.69~6/RELEASE_ARM64_T7000"}
```

**Contrat sep re-passé sur stock** — `python3 contracts/sep_hooks_18.py kernels/kernel.22M84.j42d.raw` :
```
55/56 checks OK (TODO = stub.sep_legacy_services : structure changée 18, documentée)
```

## 3. Adresses finales (kernel patché)

- **Caves** : bv `0x78e8fd0` (96 o, __PLK_TEXT_EXEC) ; sep `0x5beb4b0` (1158 o) ;
  lse `0x5beb940` (896 o, table incluse `0x5bebbb8..0x5bebcc0`) ; sks `0x5bee3f0` (2888 o).
- **Hooks** : bv `0x6b35f9c` ; sep `0x6600ccc` ; lse `0x7302020` ; sks (8 sites MODERN
  du contrat) `0x6626be4, 0x6626d94, 0x6627124, 0x662736c, 0x6627ff0, 0x6628c50,
  0x6628fc4, 0x6629244`.
- **Refs LSE repointées** : `0x7301038, 0x7301040, 0x7301054, 0x7301188, 0x7301230`
  (base `0x5bebbb8` / end `0x5bebcc0`) ; panic `0x71889c8` → table native (non patché).
- **Sandbox** : extension `+0x10c000` ; B `0x7e6c000` ; platform `0x7f53680` ;
  sites `0x653b304/0x653b314/0x653b734/0x653b73c/0x653b748/0x653b75c/0x57f1db0`.
- **vtable manager** (base statique 0x6eae728) : endpoint `+0x550` (0x65da2f8, cmp w3,#0x20),
  allocate `+0x558` (thunk 0x660bb50), register `+0x490`, workloop `+0x378`,
  add `+0xa0`, start `+0xb0`, input `+0x100`, output `+0x108` — tous exercés par la cave sep.
- **IM4P** : `kc.full.lzss` (complzss + watchtower 32 768 o) — la signature img4 est
  côté refract : `self.t.img4_sign_replace(ref, out, "rkrn", full)` (core/flow.py:541,
  flow `_pack_kc` flow.py:528-548, roundtrip img4_extract+cmp inclus).

## 4. Corrections M1→M2 (vérifiées sur binaire, contrats mis à jour)

1. **Wake SEP MORTE** : la fonction wake native `0x65dac88` (log 0x82090019) est du code
   mort dans 22M84 (zéro bl/pointeur ; assert_wait 0x65f8ad8 + thread_block 0x65f8dcc
   n'ont qu'elle comme caller ; idem 22H390). Le flux 18 est asynchrone (callback
   0x6600db0). → **pas de hook wake** ; la cave sep garde wake/irq/services **dormants**.
2. **page_size 18 = 0x1ac** (0x65c2678 ; 16.6 : 0x184), **state = 0xdc** (0x65d8bec),
   **buffers 0x4000/0x1000** (alloués via slot 0x558).
3. **ABI backup v1 re-dérivée** : wrapper 18 mappe w4←w6, x5←x7, w6←(s0&~0x10),
   x7←s8, s0'←s0x10, s8'←s0x28 (ptr-vers-ptr clé out), s0x10'←s0x30 (ptr-vers-u32 len).
   Vérifié : `bl 0x6627eec` en place, `and w11,#0xffffffef` dans la cave.
4. **EXTERNALS donor 19H422→22M84** (8 cibles, hardcoded sks_rpc_18.py:32-42) :
   canary 0x6f111a0→0x6eb2b10 ; string 0x579d8c9→0x5960d1d ; gate 0x7a4a2c0→0x7b53460 ;
   log 0x65f86e8→0x660c510 ; free4 0x6612de0→0x662d37c ; free2 0x6612864→0x662cdd0 ;
   panic 0x6612ba0→0x662d118 ; req_init 0x660e430→cave req_init_local.
5. **BUG M2 découvert et corrigé dans `relocate_body`** (sks_rpc_18.py:49) — les corps
   donor étaient corrompus par 3 fautes d'encodage, attrapées par re-diffusion
   donor↔cave :
   - `ops[0].reg` est l'**enum capstone** (X8=194), pas le numéro machine → Rd corrompu
     (194&0x1F=2) + débordement dans immhi (+0x18000) — ex. canary encodait
     `adrp x2,#0x6eca000` au lieu de `adrp x8,#0x6eb2000` ;
   - masque du `add` inversé (`~0xFFC003FF` garde l'ancien imm12 → OR 0x8C9|0xD1D) ;
   - scale ldr inversé (`bit30` : ldr x=8, w=4 — le code faisait l'inverse → #0x1620
     au lieu de #0xb10). Corrigé + **self-test intégré** (sks_rpc_18.py:126) : le
     relocate re-désassemble le corps produit et lève si une paire ne re-résout pas
     vers sa cible 18. Le build ne peut plus produire du corrompu silencieusement.
6. **Trailers __LINKEDIT stock** : 4 pointeurs préexistants (ex. file+0xae4a38 →
   0x7e78000, contexte `__LINKEDIT\0`) pointaient **déjà hors de tout segment** du
   stock (morts). La greffe leur donne du contenu mais ils sont inchangés
   (diff.confined) — documentés, risque nul attendu.
7. Contrat `sep_hooks_18.py` enrichi M2 (~28 ancres) : **55/56** (TODO = services lazy).

## 5. M3 — intégration refract comme target 18 (liste précise)

1. **Chaîne** : remplacer `m2/k18.py` par les originaux refract
   (patches/n56/shared/impl/common/macho.py + core/assembly.py — mêmes signatures),
   porter build18.py en `patches/n56/ios18/impl/kc/` à côté de ios16 ; les 5 patchs
   deviennent des classes Patch avec `apply(ctx, raw)` + rapports.
2. **Signature IM4P** : reprendre `_pack_kc` (core/flow.py:528-548) —
   `img4_sign_replace(ref, out, "rkrn", kc.full.lzss)` + roundtrip `img4_extract`+cmp.
   kc.full.lzss M2 est déjà au bon format.
3. **strip_tv peeling physique** : les 2 refs contestées documentées — (a) branche
   Libm `0x64caab0`→IODisplayPortFamily (morte, octets invalides derrière :
   dé-code désynchronisé si on touche), (b) adrp APFS `0x6ae1860`/`0x6b38f78` « vers »
   AppleBluetoothRemote __DATA = **faux positif** (base résolue 0x7baf458 = __DATA
   d'APFS, ldxr/stxr légitime, artefact du scanner sur code outliné). Re-dériver la
   règle walk kalloc xnu24 + ignore-lists.
4. **Kext transplants iPhone** (kc_expand, mécanisme prouvé au boot 16) : kexts
   iPhone absents du tvOS (audio, baseband, GPU/PowerVR, WLAN…) — sélection à dériver
   du diff 22H390 j96 ↔ 22M84 j42d.
5. **Patchs 16 non portés** (absents M2 car non requis par le boot kernel-only) :
   sks_data, art_wait, apfs_unenc, pmu_null, sandbox_builtin (A), protobox — à porter
   avec re-dérivation des adresses 22M84.
6. **DeviceTree n61** : adaptation du DT (rôles vol.fs_spec déjà hookés côté kernel).
7. **Qualification au boot** (matériel) : wait SEP asynchrone (risque n°1, cf §6),
   LSE avec une app réelle (YouTube), sandbox extension, puis critère final
   YouTube/YouTube Music natifs (iOS ≥ 17).

## 6. Risques

- **Wait SEP asynchrone non qualifié** : le port 16 attendait SEP via wake+irq hookés
  synchrones ; en 18 la réponse arrive par callback (0x6600db0). La cave sep suit ce
  flux, mais rien ne le prouve hors matériel. La cave garde les hooks wake/irq
  **dormants** pour repli si le boot 18 s'arrête sur un wait SEP.
- **Valeur d'état IRQ « waiting » non re-dérivée** (16.6 : `==8` ; le natif 18 compare
  `#4` ailleurs) — le hook irq dormant garde le `#8` du 16.6 ; à calibrer au besoin.
- **req_init delta** : uuid ops 1/2 du donor non portés (ops 9/15/16/61 portées) —
  si les premiers tests SKS échouent, porter les uuid ops depuis 19H422.
- **Services lazy** : le seul TODO du contrat sep (structure changée) — non bloquant
  pour l'init SPLIT, à surveiller au boot.
- **Sandbox** : extension __PRELINK_INFO + greffe — mécanisme kc_expand prouvé au 16,
  à re-valider au boot 18 (les 4 trailers __LINKEDIT documentés §4.6).
- **Code signature** : non recalculée M2 — c'est le rôle d'img4 -R côté refract (M3).
- **LSE** : perf des traps (chaque accès atomique émulé passe par la cave) — le 16.6
  a tourné ainsi sur A8 ; à confirmer avec YouTube (app LSE-heavy).

*Références rapides : chaîne m2/build18.py:33-107 ; relocate corrigé m2/sks_rpc_18.py:49-160
(self-test :126) ; verify m2/verify18.py (101 checks) ; greffe m2/sandbox_18_graft.py ;
gardes strip m2/build18.py:56-73 ; complzss/watchtower m2/build18.py:80-97 ;
pack refract core/flow.py:528-548.*
