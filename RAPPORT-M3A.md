# RAPPORT-M3A — Intégration du mix iOS 18 dans refract + boot pack offline (phase A, hors téléphone)

**Mission** : mix18-M3A — intégrer le mix 18 (kernel tvOS 18.6 22M84 j42d + userspace iPadOS 18.7.12 22H390 J171) dans le pipeline `repos/refract`, compiler et vérifier le boot pack **offline**, rejouable. Phase A uniquement : aucun geste téléphone, aucune commande USB.

**Brananche** : `m3-n61-ios18` (depuis `j3-n61-ios16`), 4 commits : `5e8f103` (core : skip-list au stream + rootdev offline), `da3e81e` (patches/n56/ios18/ complet), `03f9c6d` (target ios18 + slot), `208e5cc` (suite de tests). `j3-n61-ios16` et `master` **inchangés**.

---

## 1. Livrable — le boot pack 18-1 (état EXACT)

`repos/refract/build/systems/18-1/` (82 Mo, workdir gitignore) — **complet, signé, reproductible** :

| Composant | Taille (o) | sha256 |
|---|---|---|
| boot_iBSS.img4 (ibss) | 186 702 | `a52da0df04cf808b614ebeb83c2d41c3e081113f00a55dbadac874e933a16792` |
| boot_iBEC.img4 (ibec) | 731 406 | `e6bc875ca24d349fc7a7d04cfec467fcc320ff02c8fe77cfc425002f9de64dad` |
| boot_DT.img4 (rdtr) | 136 906 | `1c14a617438a3a2db1f61004628850f5469f6cebf40279e5868f28bd34331f94` |
| boot_TC.img4 (rtsc) | 76 638 | `1958e394aeb631247e72d80f4df5d0187888a2fe550a5e1d458b95882c7e6fa7` |
| boot_KC.img4 (rkrn) | 20 848 183 | `fb8b73759bd4a0f1c10b33344b6690d630b8777ab7ec27b4716b8415bbdd2527` |
| boot_logo.img4 (logo) | 12 334 | `8d0058edcb8dc0528949de615dd193ca5a7bb2dbac66da7d9a07889c0a2ccae3` |

- **Chaque composant embarque l'IM4M exact** (`state/n61/IM4M.bin`) — vérifié par inclusion d'octets (test `test_every_component_signed_with_im4m`) ; `img4 -i` extrait chacun avec le bon tag.
- **boot-args** : `rd=disk1s4 amfi_get_out_of_my_way=1 cs_enforcement_disable=1 wdt=-1` — le rootdev vient du record 18-1 (s4) ; iBEC kairos-patché pour `disk1s4`.
- **Reproductibilité prouvée** : deux builds indépendants (workdir officiel + workdir jetable) → **6/6 composants byte-identiques**. Le manifeste `boot.json` porte les empreintes de composants → à l'install, le pack est réutilisé tel quel (aucune reconstruction).
- Le KC roundtrip (décompresser le rkrn signé == kernel d'entrée) est vérifié **dans le flow** à chaque build (`_pack_kc`).
- Le slot **18-1** (System18-1/Data18-1, s4/s6, `installed=false`) est créé dans `state/n61/volumes.json` — même claim s4/s6 que 16-1 (plan singleboot : le 18 remplacera le 16 sur ces slices) ; création via `slots.new_system` en contournant le contrôle de double-occupation, **transitoire documenté** : l'install phase B commence par retirer le record 16-1, la validation des slices se refait alors normalement (`_check_slices`).

## 2. Ce qui est intégré (avec preuves)

### 2.1 La chaîne KC 22M84 — le nœud M2, rejouable par le flow

`patches/n56/ios18/kc/` + `impl/kc/` : la chaîne est déclarée comme transforms du flow (pas un artefact figé) :

```
kc.j42d18_clean (KPlooshFinder) → kc.strip_tv → kc.boot_volumes → kc.sep_endpoint
→ kc.sks_rpc → kc.lse_emul → kc.sandbox_graft → kc.core_patches
```

- **Test d'intégration n°1 : BYTE-EXACT ✓** — la chaîne M2 seule (boot_volumes→sep_endpoint→sks_rpc→lse_emul→sandbox_graft, ordre + claims de `build18.py`) rejouée sur le kernel stock donne **sha256 `cdb5e2edf98d9824…` = l'artefact M2** (`mix18/m2/build/kernel.22M84.patched.raw`). Encapsulé dans `core/test_n61_ios18.py::KCChainByteExactTests` (~67 s). Le kernel final du pack diffère de l'artefact M2 **par contrat** (KPloosh + strip_tv + core_patches s'ajoutent).
- **KPlooshFinder requis et prouvé sur 22M84** : 3 régions/18 octets, toutes AMFI `__TEXT_EXEC` (0x5d0a174 ret0 gadget, 0x5de9392 cmn) — le J3 a booté AVEC ploosh → base 18 = ploosh.
- **strip_tv = peeling physique** : 9 kexts tvOS retirés, 1 507 358 o libérés, chaîne `__PRELINK_TEXT` 160/160 en-têtes intacts (règle walk xnu24 re-validée : `prelink_text_chain` du 16 atteint tous les en-têtes, même règle que xnu 15/22). Les 2 refs contestées M2 traitées par whitelist **byte-verified** (échec de build si un octet dévie) : branche morte Libm 0x64caab0 (mot 0x9406e7b5, 0 référence entrante), faux positifs adrp APFS 0x6ae1860/0x6b38f78 (adrp+add résout réellement à 0x7baf458 = `__DATA` APFS, ldxr/stxr légitimes).
- **Contrats M1 greffés** (manifeste du pack, tous les reports vérifiés) : sep_endpoint (SPLIT init 12 endpoints), sks_rpc (8 ops installées : file_op_v1/v2, file_wrap_v3, file_unwrap_v2, backup_rewrap_v1, media_create_v1, media_unwrap_v1, sks61_v1 — corps v0 du donor J96 19H422, table externe M2 byte-vérifiée), lse_emul (11 entrées, cave 0xfffffff005c03620), sandbox_graft (extension 0x10c000, builtin_b 947 825 o + platform 142 521 o depuis le kernel ipad7c, 12 checks pre, builtin_a tvOS intact).
- **core_patches = les 5 re-dérivations 22M84** (M2 §5.5), toutes byte-anchored : art_wait @0x65de93c, sks_data 6 sites (0x6b37948/0x6aaab84/0x6aaac64/0x6aac44c/0x6aac460/0x66223e0), apfs_unenc tbnz @0x6b1d530→nop, pmu_null @0x5e7b66c + cave k18, sandbox_builtin @0x654ea68 (cmp/b.eq/b).
- **Ordre vérifié par test** : strip_tv AVANT sandbox_graft (le peeling réécrit `__PRELINK_INFO` en place ; après le graft ça zéroterait les blobs étendus).
- **Cave claims réinitialisés par le base à chaque build** — correctif de non-déterminisme (voir §3).

### 2.2 TrustCache v2 (compat §5)

`impl/trustcache.py` : parseur **v2** (header `<I version=2 + uuid 16 o + <I count`, entrée **24 o** = cdhash20 + hashtype + flags + constraint2). Les 3 caches Apple chargées par range-fetch (membres CLAIRS des IPSW, pas d'AEA) et préposées dans `ipsw/cache/derived/ios18-22H390/trustcaches/` :

- trst rootfs `094-32804-046.dmg.aea.trustcache` : **2 830** entrées
- trcs SystemOS `094-33089-046.dmg.aea.trustcache` : **89**
- trca AppOS `094-32850-046.dmg.trustcache` : **30**
- **merge dédupliqué = 2 949 lignes** (zéro chevauchement), uuid v5 du contenu → pack TC byte-reproductible.
- Les cdhash re-signés de l'install s'ajoutent quand `dyld4k/cdhashes.txt` ou `OUT/*.cdhashes` existent — **le TC se reconstruit à l'install** (précédent J3 bluetoothd) ; le pack offline = 3 caches Apple fusionnées, `resigned=0`.

### 2.3 Rootfs pipeline 18

- **Source J171 = `.dmg.aea`** : `impl/rootfs/common.image()` déchiffre **en flux** (`aea_stream.py`, prouvé octet-par-octet contre `/usr/bin/aea`, PACSCAN §8) directement depuis l'URL IPSW (pas de .aea intégral sur disque), clé M0 (`keys/KEYS.json`), avec **df-check plancher 1,5 Gio avant chaque flux > 1 Gio** et pic disque documenté (os 6,85 Go / cryptex_os 3,96 Go — séquencés, jamais simultanés ; nettoyer après consommation).
- **Skip-list AU STREAM** (STORAGE §1.3–1.6/§3.6, items 1–7) : `Ramdisk.deploy_tree(source, dest, exclude=skipped)` — pruning pendant le walk (pas de rm post-stream) : LinguisticData hors en/fr (**bundles en/fr gardés avec leur contenu**), `System/Library/PreinstalledAssetsV2/RequiredByOs`, `private/var/staged_system_apps`, `usr/standalone/update`, `System/Library/Health`, `System/Library/NanoTimeKit`, `System/Library/Assistant`, `PingFang.ttc`. L'émoji (`AppleColorEmoji-160px.ttc`) est post-validation (référencé en dur par libGSFont) — **pas** dans la liste. Jamais-couper protégés par test : Keycaps/PhoneKeyCaps, `usr/standalone/firmware`, `usr/libexec`, Setup.app, AppStore.app.
- **Cryptex SystemOS/AppOS greffés comme en 16** : `rootfs.base_stream` déploie `os` + cryptex OS/App dans `private/preboot/Cryptexes/{OS,App}` + symlink dyld cache.
- **Jetsam install-time** (uimem B4) : base J171 + compose N61 (9 valeurs partagées 16) + AFTER (SpringBoard InactiveSoft 150, WebKit.GPU ActiveSoft 150), plist binaire root:wheel 644, sync.

### 2.4 DT 18

`dt.base` = l'arbre natif N61 iOS 12 (base du 16, prouvée J3) + `dt.platform` partagé (mémoire 1 Gio, NVRAM, rom-panic-bytes, Stockholm GPIO, jpeg mapping, watch) + `dt.boot_volumes` (bind_tree, fstab rôles 1/64, xART/Preboot/Update/Hardware retirés — pattern 16 inchangé) + **`dt.xnu24`** (banques NVRAM + renommage `disk0s1s`→`disk1s` ; sites 22M84 re-vérifiés : nvram-bank-count @0x96efb, AppleAPFSContainerScheme @0xa8e9fb ; volumes `/dev/disk1s4` `/dev/disk1s6`). Compile en img4 signé ✓ (136 906 o, phandle check OK).

### 2.5 Le target ios18 dans refract

`systems/ios18.py` (vanilla : aucune jailbreak_mode déclarée → `require_backend` inactif) + `ports/n61.py["ios18"]` (patch_groups `n56/shared`+`n56/ios18`, kernel_ref `j42d18_kernel`, source_profiles n66/j96/j42d18/j171 — **j42d18 sans rootfs_entry** : tvOS ne fournit QUE le kernel). `features = ["core", "sep"]` : les transplants kext iPhone (touch/camera/audio/motion/…) sont des greffes install-side différées (compat §9), le slot vanilla ne les déclare pas — un patch 18 non-sélectionné ne peut pas rater le boot.

## 3. Bugs trouvés et corrigés en route (transparence)

1. **Rootdev offline cassé (hérité du 16)** : `build --system` sans téléphone passait `-d None` à kairos → iBEC avec rootdev « N ». Corrigé par `apply_slice_bootargs` (core/installation.py) appelée par `make_flow` quand un record est résolu. Bénéfice : pack offline == pack install-time (mêmes empreintes).
2. **Non-déterminisme du KC par pollution de claims** : `kc18-claims.json` survivait aux runs avortés → le run suivant allouait ses caves en évitant des claims fantômes (8 563 o de diff constatés). Corrigé : le base réinitialise le claims à chaque build. Preuve : double build → 6/6 byte-identiques.
3. **uuid4 dans le TC** → boot_KC/TC non reproductibles. Corrigé : uuid v5 du contenu.
4. **`skipped()` excluai le CONTENU des bundles en/fr** (le garde ne s'appliquait qu'au nom de base du chemin). Corrigé : le verdict se prend sur le composant bundle (index 3), le contenu suit son bundle. Testé.
5. **Fuite de 42 Mo à chaque build** : le step-dir `boot_volumes/` échappait au `_prune` du flow (préfixe `boot_` protégé pour les img4). Corrigé : les step-dirs s'appellent `kc18_<step>`.
6. Syntaxe/mineurs : `re-signed` keyword invalide, imports inutilisés, parsing hex des claims M2 (strings vs ints).

## 4. Ce qui est DIFFÉRÉ à l'install / phase B (et pourquoi)

| Item | Statut | Où ça se rejoue |
|---|---|---|
| **dsc_resign 18** (dyld cache 4K pages re-signé host-side) | Différé : pic disque ~5,6 Go (10 Go libres actuels + Google Drive) | Install : TC reconstruit avec les cdhash re-signés (le builder les mange dès qu'ils existent — précédent J3 bluetoothd) |
| **Extraction AGX tvOS 18.6** (bundles AEA) | Mécanisme prêt (précédent `agx.py` 16 + aea_stream), extraction réelle à l'install avec les clés | Install, avant patch-rootfs GPU |
| **Greffes kext iPhone** (transplants touch/camera/als/motion/audio du 16) | Pas déclarées dans le slot vanilla (features core+sep) | Phase B post-premier-boot, par greffe compat §9 avec les donors 15/16 |
| **Mesa** (donor kernel ipad7c présent dans derived/) | Non intégrée offline | Phase B : greffe du pattern 16 (`port_mesa`), donor déjà local |
| **lsd / activation UIK** | Non re-dérivé offline | Phase B si activation/App Store exige |
| **sandbox_protobox 18** | Site pas retrouvé par le pattern 16 — **ne pas forcer** (documenté) | Le graft sandbox M2 couvre le risque principal CommCenter/ptpd |
| **KPF/palera1n (jailbreak)** | dyld 18 = bloqué-M0 | Hors périmètre M3A ; slot vanilla |
| **UI premier boot** | Rien à faire (uimem) : idiom phone porté par le DT natif ; PAS de wallpapers HEIC, PAS d'overlay Gestalt | — |
| **Singleboot (suppression du 12)** | Dossier RAPPORT-SINGLEBOOT GO sous conditions — ses préconditions (donor snapshot, backups 2 exemplaires, IPSW 12 signé) sont dans SA checklist §5.2, pas la nôtre | Après validation matérielle du 18 (sa checklist §5.2.1-7) |

## 5. Commandes rejouables (offline, depuis `repos/refract`)

```bash
git checkout m3-n61-ios18                    # 5e8f103 + da3e81e + 03f9c6d + 208e5cc
REFRACT_DEVICE=n61 .venv/bin/python refract.py build --system 18-1   # rebuild les 6 composants (byte-exact)
REFRACT_DEVICE=n61 .venv/bin/python -m unittest core.test_n61_ios18  # 13 tests (~70 s, dont byte-exact M2)
REFRACT_DEVICE=n61 .venv/bin/python -m unittest core.test_n61_ios16   # régression 16 : 14/14
shasum -a 256 build/systems/18-1/boot_*.img4                          # == table §1
```

Préconditions locales (toutes déjà en place, gitignorées) : `ipsw/cache/derived/ios18-22H390/{j42d/kernel.raw, j42d/KernelCache, ipad7c/kernel.raw, trustcaches/*3, keys/KEYS.json}` ; `ipsw/cache/derived/ios15-19H422/{j96/kernel.raw (donor v0 SKS), n61/DeviceTree.jsonc, n66/DeviceTree.jsonc}` ; `ipsw/cache/derived/extracted/n61ap_ios12/{iBSS,iBEC}` ; `ipsw/iPhone_4.7_12.5.8_16H88_Restore.ipsw` (logo) ; `state/n61/IM4M.bin` ; l'artefact `mix18/m2/build/kernel.22M84.patched.raw` (test byte-exact ; surcharge `MIX18_M2_KERNEL=…`). Manquant : `patches.n56.ios18.inputs.generate_for` re-prépeuple par range-fetch (zipfetch, pas d'IPSW entier).

## 6. Tests — état

- `core/test_n61_ios18.py` : **13/13 OK** (config target, ordre chaîne, **byte-exact M2**, TC v2 réel + merge + uuid stable, skip-list ×3 (sémantique + jamais-couper + pruning deploy_tree sur arbre factice), rootdev offline idempotent, pack sanity ×3 (IM4M/tags/manifeste)).
- `core/test_n61_ios16.py` : **14/14 OK** (2 skips préexistants : donors absents, thermal dmg absent) — le 16 n'est pas cassé.
- Discover complet : 143 tests = baseline `j3-n61-ios16` (2 failures + 13 errors **préexistants** : snapshots donors absents sur ce Mac, identify iOS 13 sans port n61-ios13) + 13 nouveaux verts. Aucune régression.

## 7. Risques restants classés (phase B)

1. **[HAUT] ENOSPD au stream rootfs** — budget 10,36 Gio, System18 skip-listé ≈ 8,4-8,6 Gio, « 0,2 Gio de liberté » (STORAGE §3.6) : **df-check avant chaque phase**, fsck_apfs -n, nettoyer les dmg décryptés dès consommés. Signature de panne : `No space left on device` à ~80 % du stream.
2. **[HAUT] Premier boot 18 sur A8** — aucun précédent empirique (le 16 = J3 prouvé ; le 18 = premier boot réel) : verbose boot attendu ; si panic kernel, les reports par-étape du manifeste + verify18 101/101 (M2) sont la grille de lecture. Signature : panic Early-Boot = KC/DT, panic post-mount = rootfs/cryptex.
3. **[MOYEN] SEP v0 pont en 18** — les hooks M2 sont dérivés, pas prouvés sur le matériel ; si `AppleSEP`/keybagd échoue, Data18 chiffrée ne monte pas (critère singleboot §5.2.5 KO) → retomber sur `data_protection none` pour diagnostiquer.
4. **[MOYEN] skip-list sans précédent boot** — items 3-7 jamais bootés (le 16 est vanilla) ; si un daemon veut un asset coupé : erreur XPC propre attendue, re-stream de l'item concerné = retour arrière.
5. **[MOYEN] dyld cache 18 non re-signé dans le pack** — différé par choix disque ; à l'install le TC absorbe les cdhash (si le re-sign échoue : AMFI tue les binaires du cryptex — signature : crash immédiat des daemons système).
6. **[BAS] Transplants absents** — touch/audio/camera greffés phase B post-boot ; le premier boot se fait sans (le 16 a prouvé le DT natif + kexts kernel-side pour le tactile de base).

## 8. CHECKLIST phase B — l'install du 18-1 AVEC le propriétaire (jour J)

> Préconditions hors téléphone (déjà réunies par M3A) : pack 18-1 compilé+sha256 vérifiés, donor snapshot s1 **pris+ vérifié+ sauvegardé hors repo** (2 exemplaires, avec `volumes.json`/`IM4M.bin`/`llb/`), IPSW 12.5.8 présent et signé (filet de secours), disque Mac ≥ 8 Go libres + df re-vérifié **avant chaque étape marquée [df]**.

1. **Re-vérifs préalables** : `slots list` (16-1 installed s4/s6, 18-1 prêt s4/s6) ; `slots verify` PROPRE ; shasum du pack == table §1 ; batterie téléphone > 50 %.
2. **DFU → ramdisk** : `sudo python3 refract.py ramdisk` (SEP vivant : `seputil --ping` avant tout).
3. **Retirer le 16-1** : `sudo python3 refract.py slots delete 16-1` — ⚠ **efface s4/s6 (le mix 16) ET le record** : c'est le geste qui détruit le 16 (précisément ce que l'install 18 va reformater) ; s1 (le 12) n'est pas touché. Le record 18-1 devient seul claimant s4/s6.
4. **`sudo python3 refract.py volumes --system 18-1`** [df] : format s4/s6 (System18-1/Data18-1), rôles 1/64 — **point de non-retour pour le 16**.
5. **`sudo python3 refract.py rootfs --system 18-1`** [df ×2] : AEA stream (os 6,85 Go puis cryptex_os 3,96 Go — **jamais simultanés** ; `rm` de chaque dmg après consommation ; skip-list active — noter `skipped_entries` du report) puis patch-rootfs (apticket, model files, jetsam, finish). Le TC et le dsc_resign se rejouent ici (`build` les reprend).
6. **`sudo python3 refract.py build --system 18-1`** : le pack est réutilisé byte-exact (ou reconstruit identique) ; TC enrichi des cdhash re-signés → re-shasum boot_TC.
7. **`sudo python3 refract.py boot --system 18-1`** : envoi tethered du pack — **premier boot du mix 18**. Verbose ; ne pas paniquer : remonter le panic verbatim dans le journal.
8. **Validation matérielle** (critères singleboot §5.2.1-7 généralisés) : SpringBoard + tactile ; Wi-Fi/audio/GPU ; Data18 chiffrée montée ; baseband ; **YouTube installé + lecture** (critère mission) ; pas de jetsam-kill en boucle ; df System/Data documenté.
9. ** Après validation** : greffes post-boot par features (`--with touch --with camera …` → rebuild+reboot), puis la piste singleboot (SA checklist à elle, préconditions §5.2 de RAPPORT-SINGLEBOOT).
10. **Pannes** : tout échec → le runbook DFU de RAPPORT-SINGLEBOOT §3 (restauration Finder 12.5.8 toujours possible tant qu'elle est signée) ; le 12 de s1 n'est touché par AUCUNE étape de cette checklist.

---

*Écritures M3A : `repos/refract` (branche m3-n61-ios18) + ce fichier. Aucune commande USB, aucun téléphone touché, aucun firmware rediffusé (tout binaire Apple reste sous `ipsw/`, gitignore — vérifié).*
