# RAPPORT M1 — mix FrankeniOS 18 : contrats et patchs kernel tvOS 18.6 (J42d, A8) + userspace iPadOS 18.7.12 (J171, A10)

Workspace : `~/Documents/iphone6-chantier/mix18/` (240 Mo). Aucune écriture hors de
mix18/. repos/refract lu en lecture seule (kernels 16.6/16.7.16 + .venv capstone).
Téléchargements : ranges uniquement, ~62 Mo au total (j42d 22M84 + 22K160,
ipad7c 22H390), disque restant ~13 Go.

**Méthode générale** : chaque adresse est ancrée par des mots vérifiés
byte-exact au runtime de l'auto-test (pas de « devrait être »). Total :
**39 + 27 + 16 + 12 + 12 + 17 = 123 checks OK** sur les contrats, tous
reproductibles par les commandes indiquées.

---

## 1. Vérifié byte-exact (auto-tests au vert)

### 1.1 Kernels (mix18/kernels/, commandes documentées dans kernels/EXTRACTION.md)
| kernel | taille | xnu | statut |
|---|---|---|---|
| kernel.22M84.j42d.raw | 42 434 560 o | xnu-11417.140.69~6 | **CIBLE** — extraits par range depuis 2025SummerFCS, IM4P décomprimé |
| kernel.22K160.j42d.raw | 41 926 656 o | xnu-11215.63.2~3 | bridge 18.2.1, tous les contrats échouent dessus (build-spécifique ✓) |
| kernel.22H390.ipad7c.raw | 48 562 176 o | xnu-11417.140.69.706.66~1 | **DONNEUR** — le kernel ipad7c n'est PAS derrière l'AEA (seuls les dmg le sont) |

### 1.2 SKS — contracts/sks_contract_18.py — 39/39
`python3 sks_contract_18.py ../kernels/kernel.22M84.j42d.raw`
- 11 fonctions SKS re-localisées adresse exacte : MODERN (8 sites de hook) :
  file_op_v1=0x6626be4, file_op_v2=0x6626d94, file_wrap_v3=0x6627124,
  file_unwrap_v2=0x662736c, backup_rewrap_v1=0x6627ff0, media_create_v1=0x6628c50,
  media_unwrap_v1=0x6628fc4, sks61_v1=0x6629244 ; V0 natifs (3) :
  media_create=0x6628a4c, media_unwrap=0x6628e30, backup_rewrap=0x6627eec
  (file op v0 = None → donor 19H422 inchangé).
- Table RPC : **82 entrées** @ 0x6eb4188 (73 en 16.6). **+1 nouvel op 32**
  (backup moderne bumpé 31→32, sites `mov w1,#0x20; blr` à 0x66281e4/0x662820c).
- ABI des callers 16.6 préservée pour 7/8 sites (backup seul évolué).
- Les encodeurs 22M84 sont **LLVM-outlinés** (thunks mov x8,x30/bl) ;
  miroir CROSS_22H390 complet (mêmes frames/formes/sélecteurs).
- 0/39 sur 22K160 ✓ (chaque contrat est build-spécifique).

### 1.3 SEP — contracts/sep_hooks_18.py — 27/27 (3 TODO documentés)
`python3 sep_hooks_18.py ../kernels/kernel.22M84.j42d.raw`
- SKS_INIT=0x6600ccc (init **SPLIT** 18.6 : + SKS_SETUP=0x6625714 qui fait
  manager→'sep-endpoint,sks'→endpoint→buffers), SKS_CALLBACK=0x6600db0
  (log 0x822800c8 inchangé), sks_enabled=0x6600bb0, sks_manager=0x6622c30,
  sks_protocol=0x6600ebc.
- HOOKS mailbox : sep_legacy_wake=0x65dacb8 (log 0x82090019 inchangé,
  transport 0x88 inchangé, wake byte 0x170→**0x199**), sep_legacy_irq=0x65d8ac8.
- Stubs GOT appariés positionnellement : assert_wait=0x65f8ad8,
  thread_block=0x65f8dcc, thread_wakeup=0x65f8e14, LOG=0x65f8cd0.
- FIELDS 24.6 : sks_input 0x138/output 0x140/endpoint 0x148/reply 0x150
  (tout -0x10 vs 16.6), enabled 0x1d8, manager cache 0x130 ; vtable mesurés
  identiques (register 0x490, workloop_add 0xa0, endpoint_start 0xb0,
  input 0x100, output 0x108).
- TODO (M2, documentés dans le contrat) : sks_input/output_bind_failed (messages
  réécrits en 18 — chemins via le helper outliné 0x660be90),
  sep_legacy_services (structure changée).

### 1.4 LSE EL0 — contracts/lse_emul_18.py — 16/16
`python3 lse_emul_18.py ../kernels/kernel.22M84.j42d.raw`
- handle_uncategorized 22M84 (trouvé via la string panic
  'Undefined kernel instruction: pc=%p instr=%x @%s:%d' @0x70501a2) :
  **HOOK=0x7302020** `cmp w8,w20` (16.6 : 0x72bc3e8 `cmp w9,w21` ; w20 =
  0xE7FFDEFE, l'instruction arrive pré-masquée), **BACK=0x7302024** (b.ne,
  mot 0x540000a1 identique 16.6), **DONE=0x7301f8c** (épilogue canary
  ldur x8,[x29,#-0x28] identique).
- Table copyio : section `__TEXT,__copyio_vectors` = **0x703dda0..0x703de90,
  10 entrées × 0x18** — même format que 16.6 (offsets relatifs à la base,
  fenêtres LL/SC 0x7187960..0x7187cd4 dans __TEXT_EXEC, 2 recover).
- Walker 18.6 : 0x7301034..0x7301088 — même boucle que 16.6
  (sub pc-base; ldr start; b.lt; ldr end; b.ge). **5 refs adrp+add** à patcher
  (16.6 en avait 6) : 0x7301038/0x7301054/0x7301188 (base),
  0x7301040/0x7301230 (end) + 1 ref panic-path 0x71889c8 non patchée
  (miroir exact du 0x71687e8 non-patché du 16.6).
- Layout saved-state INCHANGÉ (flavor 0x14, pc +0x44/+0x108, cpsr +0x48/+0x110,
  x[] +8, instr [sp,#0x24]) → lse_emul.S porte à l'identique, seul le recover
  devient `cmp w8,w20`.

### 1.5 Sandbox — sandbox/sandbox_18.py — 12/12 × 2 kernels
`python3 sandbox_18.py verify <kernel> --side j42d|ipad7c`
- j42d 22M84 : builtin B @0x589ce80/0x84359 (load 0x653b304), builtin A
  @0x5813fd0/0x888e6 (load 0x653b70c), platform @0x57f1fa0/0x22029
  (init 0x653b734 ; struct 0x6e99000, q0 0x57f1db0=(0x26,0x1a8), ops 38).
- ipad7c 22H390 : builtin B @0x5760db0/0xe7671 (load 0x6a410c4), builtin A
  @0x56af270/0xb1576 (load 0x6a414e0), platform @0x568c5b0/0x22cb9
  (init 0x6a41508 ; struct 0x6f8a9a0, q0 0x568c3b0=(0x2e,0x1b0), ops 46).
- Calibration de la méthode sur 16.6 : les 3 blobs 16.6 (0x59f8670/0xa528c,
  0x5a9d900/0x25fa1, 0x59df730/0x188d9) retrouvés exactement.
- **Diff décisif** : CommCenter=0 et ptpd=0 dans les collections tvOS 18.6
  (vs 9 et 7 côté iPadOS) — le défaut 16.6 (iokit-open-user-client failed MACF)
  persiste en 18, la greffe iPadOS est justifiée. 6 blobs extraits (.bin)
  + DIFF.md avec le mécanisme de greffe complet (adrp+add x2 + movz/movk w3
  + params platform).

### 1.6 strip_tv_18.py — verdict OK
`python3 strip_tv_18.py kernels/kernel.22M84.j42d.raw --kernel16 <20M73> --out .`
- **166 dicts kext** dans _PrelinkInfoDictionary (164 bundle-ids uniques —
  parse personnel ; les personalities référencent aussi des bundle ids).
- Les 9 cibles 16.6 (8 REMOVE + 1 OPTIONAL) **toutes présentes** en 18.6,
  **0 bloqueur** (aucun kext conservé ne dépend d'elles — OSBundleLibraries).
  Personalities vérifiées : ANXDPTX `lpdp-phy,s8001`, HSICEthernet `lan1`,
  ExternalPowerMonitor `pmon,1`, TiSerialFlasher `mcu-nmi`,
  BluetoothRemote IOHIDInterface, STDP2700 IODPDevice, gPTP IOTimeSync.
- **Peeling = mêmes 9 cibles que 16.6.** Table JSON : kext-table-22M84.json.
- Nouveaux kexts 18.6 vs 16.6 (4) : AppleA7IOP-AKFWrap-v1 (`iop,s5l8960x`
  = A7 — ne matchera pas l'A8 du n61, inoffensif), ApplePIODMA,
  IOGameControllerFamily, IOPortFamily (0 personality actionable).
  Disparu : AppleEmbeddedBluetoothMultitouch.

### 1.7 dt_xnu24 — dt_xnu24/boot_volumes_18_sites.py — 17/17 + DT-XNU24.md
- **rd= / rootdev / root-matching inchangés** 16.6→18.6 (strings byte-identiques
  dans le même voisinage) ; disk1sN n'est pas codé dans le kernel (runtime APFS).
- Kext APFS 22M84 : stub 0x5b0c200, **__TEXT_EXEC 0x6a8f000/0x1297cc**.
- Lookup de rôle fstab (l'unique adrp+add `vol.fs_role` du kernel) :
  +0xA6F88, get_property +0x41D4C, erreur +0xA6E98, store fs_spec +0xA6FA0
  (champ +0xe8 INCHANGÉ), hook candidat +0xA6FA4. Deltas : nœud DT x25→x27,
  buffer [sp,#0x56]→[sp,#0x36], plus de madd 0xec à ce site (entrée directe x28).
- Patch de test : non trivial (cave + réécriture adrp comme 16.6) → mécanisme
  documenté dans DT-XNU24.md §3, sites tous vérifiés.

---

## 2. Localisé mais pas re-dérivé (transféré à M2)

- sep_endpoint_18.S : adaptation à l'init **split** (hook SKS_INIT 0x6600ccc +
  ré-entrée SKS_SETUP 0x6625714), champs -0x10, vtable manager_endpoint/
  allocate dans le helper outliné 0x660be90.
- sks_rpc_18.S : wrapper à adapter **pour le seul backup** (op 31→32, 2 sites
  `mov w1,#0x20; blr` 0x66281e4/0x662820c) ; les 7 autres ABI sont inchangées.
- Greffe sandbox : implementation (repoint adrp+add + tailles + params
  platform + re-scan de refs comme _references() 16.6).
- boot_volumes_18 : fenêtres fstab/get_property à re-hacher (les sha256 16.6
  ne s'appliquent plus, fstab recompilé), cave 80 o à ré-allouer.
- Peeling effectif : zeroing des segments, réécriture plist + slots KASLR
  (machinerie strip_tv.py 16 à portée, cibles validées ci-dessus).
- Donor_map SKS : fenêtres 19H422↔22M84 documentées dans le contrat (risque
  outlining LLVM à traiter en M2).

## 3. Bloqué

- **Rien côté kernels.** L'AEA ne bloque que les dmg du userspace (dyld cache
  iPadOS 18.7.12 = M0, hors scope). Les kernelcaches j42d/ipad7c sont extraits
  et vérifiés. GPU/AGX et activation = M3+ (hors scope, non entamés).

## 4. Delta précis restant avant M2 (build kernel 18.6 patché)

1. Écrire les .S 18 (sep_endpoint_18.S, sks_rpc_18.S, lse_emul_18.S) : les
   trois contrats donnent toutes les adresses/anchors ; seuls les deltas
   documentés (init-split, op 32, w8/w20) changent vs 16.6.
2. Implémenter les patchs py 18 (transplants de sep_support/strip_tv/
   sandbox_collection/boot_volumes) — méthode 16 à l'identique, cibles
   revalidées par les auto-tests ci-dessus.
3. Recompresser (complzss/bvx2) + repack IM4P via outils refract (lecture).
4. Calibration finale : exécuter chaque verify sur le kernel patché
   (mêmes commandes que §1).
