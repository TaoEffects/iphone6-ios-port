# J3 — Revue du port « n61 iOS 16.7.16 » (PR#24 gieminhh) sur refract, branche `j3-n61-ios16`

**Périmètre** : revue de code pure + tests unitaires host. Aucun contact téléphone, aucune commande appareil, aucun téléchargement. Écrits limités à `rapports/`. Le dépôt refract n'a **pas** été modifié — les correctifs sont livrés dans `j3-pr24-fixes.diff` (568 lignes, 19 fichiers), testés en copie scratch puis re-validés par `git apply --check` sur une copie vierge de la branche.

**Méthode** : lecture intégrale du diff PR#24 (notes/pr24-n61-ios16.diff, 1982 lignes) + des fichiers du port ; traçage de toutes les chaînes de consommation (inputs → DT/KC/rootfs → slots/volumes → SEP) ; **déverrouillage des données matérielles réelles déjà présentes sur ce Mac** (IPSW n61 12.5.8, DT n61 natif, noyau iphone7, dmg D21, tempranillo) pour exécuter les tests que le squelette n'avait jamais fait tourner.

**Verdict global** : le squelette est mieux foutu qu'un simple copier-coller — le paramétrage par modèle (`core/native_device.py`, `items_for`, `model=`) touche les bons endroits et ses données matérielles (wlan, thermal, touch) sont **exactes** (vérifiées contre les binaires réels). Mais il reste **n56-pur sur 7 familles de chemins** : le port n'aurait jamais atteint le téléphone — il meurt au premier `ensure_derived` (profil `n56` inexistant), ou pire, **si un cache n56 pré-existait, il aurait silencieusement installé le DeviceTree de l'iPhone 6 Plus sur un iPhone 6** (écran/tactile faux = boot raté garanti). Tous les correctifs indispensables sont dans le diff, et la chaîne DT est maintenant **validée de bout en bout sur le DT n61 réel**.

---

## 1. DeviceTree — le DT de base était celui de l'iPhone 6 Plus ❌→✅ (fix livré)

**Constat** : `ports/n61.py:45` déclare `"n56_dt": "../ios15-19H422/n56/DeviceTree.jsonc"` — l'arbre natif **N56** (iPhone 6 Plus, 5,5"). `patches/n56/ios16/dt/base.py:16` consomme `ctx.donor("n56_dt")`. Or la mécanique refract construit `dt.base` exactement comme n61-patcher : `patch_native()` part du DT **natif du device extrait de son IPSW 12.5.8** (`patches/n56/shared/impl/inputs.py:64` — `extract(archive, "n56ap", "16H88", source/"n56")`), puis greffe `/filesystems`+`/osenvironments` du DT n66 19H422 (`dt_patch.py:92-153`).

Preuve que le PR *savait* que le DT devait être n61 et ne l'a pas branché : `dt_patch.py:181` (ajouté par le PR) exige `target-type ∈ {N56, N61}` et `dt_patch.py:232` fabrique l'alias tactile `multi-touch,{model}` — **avec le DT n56, model=N56 → alias `multi-touch,n56`, alors que le multitouch n61 répond à `multi-touch,n61`** (vérifié dans le DT natif n61 : `arm-io/spi2/multi-touch compatible = "multi-touch,n61"`). Touch mort dès le boot.

**Correctif livré** (voie n61-patcher : DT natif n61 depuis l'IPSW 16H88) :
- `patches/n56/shared/impl/inputs.py` paramétré par profil natif (`n56`→n56ap/barbera, `n61`→n61ap/tempranillo) ; `outputs(native)` ;
- `patches/n56/ios16/inputs.py` : `generate_for` prend `ctx.ipsw_input(ctx.native)` (plus de `ipsw_input("n56")` — qui mourait : `core/context.py:199` « profile 未声明 ipsw 文件名 ») ; gate device-aware via `OUTPUTS_FOR(ctx)` (`core/context.py` étendu) ;
- `ports/n61.py` : `"n61_dt": "../ios15-19H422/n61/DeviceTree.jsonc"` ; `patches/n56/ios16/dt/base.py` + `ios15/dt/base.py` consomment le DT **du device** (`{device}_dt` / `source/{device}/DeviceTree.jsonc`).

**Validation sur données réelles** (scratch, IPSW réels) : extraction n61 OK (target-type **N61**) → `patch_native` OK (garde N56/N61 passée, phandle check OK, fstab System role 1 / Data role 64, Baseband-Data 128 conservé, xART/Preboot/Update/Hardware virés) → alias tactile **`multi-touch,n61\0multi-touch,j96\0`** → `dt.platform` (dram-size 1 GiB, nvram-bank-size 8192, stockholm `nfc,primary,gpio`, sep `rom-panic-bytes` 48 — toutes les propriétés lues existent dans le DT n61 natif, vérifié) → `dt.boot_volumes`+`dt.xnu22` → fstab **`System role 1 → /dev/disk1s4`, `Data role 64 → /dev/disk1s6`** (binding slots 4/6 simulé). Le DT final fait 130 324 o.

## 2. devices/n61.py vs faits matériels n61 — 1 erreur dure, 1 reliquat J2 ❌→✅ (fix livré)

Comparé à `n61-patcher/targets/n61_ios13.py:12-19` : `model n61ap` ✓, `product iPhone7,2` ✓, `pmu d2186` ✓, `touch multi-touch,n61` ✓, `codec CS42L67` ✓, `charger SN2400` ✓, `slices {1,2,3}` ✓ (SystemA/DataA/baseband), logo `applelogo@2x~iphone` ✓ (4,7" = @2x). Écran 4,7" 750×1334 : porté par le DT natif (point 1) — rien à déclarer dans `devices/`.

Deux erreurs :
- **`rootfs_entry: "038-87140-057.dmg"`** (`devices/n61.py:20`) = le DMG rootfs du **n56**, copié de `devices/n56.py:17`. Le dmg 4,7" est **`038-87263-058.dmg`** (n61-patcher `targets/n61_ios13.py:24` ; confirmé : c'est lui qui contient `Library/Audio/Tunings/N61/{ANC,AU,Sidetone,VAD,VPV3}` et `tempranillo.{trx,clmb,txcb}` — l'entrée n56 n'existe pas dans l'IPSW 4,7"). Consommé par `ctx.rootfs_dmg(native)` → `mount_rootfs(native)` (fallback thermal `thermal.py:20-27`, chemin ios15 thermal15) → **die** « n61 IPSW 中没有 038-87140-057.dmg ». Corrigé + `thermal.py` lit désormais l'entrée dans le profil.
- **`ramdisk.port: 2222`** (`devices/n61.py:29`) : le port du ghost iproxy root de la nuit J2 (n61-patcher a fui vers 2224). refract auto-guérit (`core/ramdisk.py:194` `_kill_stale_proxy` + scan 2222..+100, lignes 202-212) donc pas un blocker — corrigé vers **2224** pour rester dans le rail J2.

## 3. Whitelist donors — cohérente SAUF l'entrée qui tue (leçon J2) ⚠️→✅ (fix livré)

`patches/n61/donor_whitelist.py` couvre correctement ce que le port ios16 lit sur s1 : overlays `device_s1:` (jetsam N61, `N61.mtprops`, MediaToolbox N61, ACTFramework N61, RegulatoryImages, `N61AP.bundle/Info.plist`, wifi B1) **et** les lectures directes `system_a()` que le test de whitelist ne voit pas (binaire `ThermalMonitor` — bien ajouté par le PR, `BlueTool`, `Mav10/`, MediaToolbox pour camera, `sep-firmware.img4`, factorydata, bluetoothd) → `core/test_donor_whitelist.py` passe pour n61.

**L'entrée mortelle : `Library/Audio/Tunings/N61`** (`donor_whitelist.py:16`). Leçon J2 (runbook run 10/11) : le boot stock iOS 12 post-effacement **purge `/Library` du volume système** — ce dossier n'existe plus sur s1. Double échec : la snapshot `tar` meurt (`core/donors.py:130-139` — la source manque) ET l'overlay `device_s1:` meurt (`core/overlay.py:84-89`, `test -e "$src"`). Fix livré, reproduction du fix J2 de n61-patcher : `parse_source` accepte le profil natif (`core/overlay.py:21`), l'item tunings devient `ipsw:n61:Library/Audio/Tunings/N61` pour tout modèle ≠ N56 (`n56_model_files.py` `items_for`), l'entrée sort de la whitelist. **Validé** : donor de test complet reconstruit → `donors.verify()` PROPRE avec la whitelist corrigée ; test d'effet non-régression n56 ajouté.

## 4. Slots/volumes — recycler s4+s6 : OUI mais avec 2 conditions opérationnelles ⚠️

Ce que refract sait faire : `apfs.append_volume()` crée un volume **à l'index choisi** (`core/apfs.py:204` — `newfs_apfs -A -o fsindex={index-1}`) → le recyclage s4/s6 est mécaniquement possible ; `_check_slices` (`core/slots.py:222-235`) accepte 4/6 (hors RESERVED 2/3) ; Data16 recréée chiffrée avec SEP vivant (`recreate_data` `systems/ios16.py:15` → `core/flow.py:146-156` delete s6 → `ensure_slot_volumes` `require_sep` + `-P`, `core/slots_device.py:56-59`) ; bootargs xnu22 `rd=disk1s4` posé par `bind_volumes` (`core/installation.py:22`).

**Condition 1 — `--slices 4/6` OBLIGATOIRE** : `free_slices` (`core/slots.py:196-203`) prend les plus petits numéros *libres*. L'orpheline s5 (oid NXSB zeropé par la chirurgie J2) est **invisible** pour `Apfs.volumes()` (`core/apfs.py:167` — `if oid`), donc identified = {1,2,3,4,6} → sans `--slices`, refract proposerait **s5** (le trou maudit) + s7 → ENOSPC (2,3 Go libres) ou pire. Avec `--slices 4/6` (`refract.py:137-140`), s5 est simplement ignorée — **refract tolère l'orpheline sans mourir** (pas de `validate_layout` global ; n61-patcher en avait besoin, refract non).

**Condition 2 — BLOCKER opérationnel : supprimer les volumes SystemB/DataB AVANT l'install**. `validate_slot_volume_names` (`core/slots_device.py:32-42`) refuse d'utiliser s4/s6 : « s4 的卷名为 SystemB，与槽位 System16-1 不符；拒绝使用 » (le nom du slot vient de `core/slots.py:60`). Et aucune commande slots ne peut les détruire : `slots format` recrée le volume **sous le même nom** (`slots_device.py:76-96`), `slots delete` refuse sur mismatch de nom (`slots_cli.py:316-318`), `slots adopt` refuse 17H35 (∉ VERSION_TARGETS n61 = {15,16}, `slots_cli.py:349-356`). Séquence jour J : ramdisk → `/sbin/apfs_deletefs /dev/disk0s1s4` + `/dev/disk0s1s6` (s6 chiffré : SEP vivant requis, cf. `delete_slice` `slots_device.py:98-112`) → `slots identify` → `all --system new:16 --slices 4/6` (recrée System16-1@s4 fsindex=3, Data16-1@s6 fsindex=5, efface le 13.7).

## 5. Overlays n56→n61 non adaptés — le PR avait fait le gros, pas le fond ⚠️→✅ (fix livré)

**Déjà paramétré par le PR (et vérifié correct)** : avgestalt `N56-N61-J71t-J72t` (`avgestalt.py:17` — matériel caméra identique 6/6 Plus ✓), bluetoothd (product type N61 via `DEVICES`), baseband (BuildIdentities `n61ap`), camera (capacité表 N61 + `CMCapture.framework/N61`), jetsam (D21 pour base + table N61 propre), thermal (embed modèle N61), b1_firmware (`N61_FILES` tempranillo), n56_model_files (`items_for` + regulatory native pour N61), touch_personality (C1,N61 natif — **extrait et validé contre le vrai noyau iphone7** : `IONameMatch multi-touch,n61`, `mt-merge-personality C1F59,1`, `AppleMultitouchN1SPI`), motion (slots 0x34/0x35 doublés), wlan (`N61_APPROVED`), regulatory (skip du helper N61).

**Les trous n56-purs que le PR n'a pas vus (tous dans le diff)** :
1. **DT natif** (point 1) — le plus grave, car *silencieux*.
2. **Génération d'inputs** : `generate_for` appelait `ctx.ipsw_input("n56")` (`patches/n56/ios16/inputs.py:20`) → die immédiat pour la cible n61 ; et si un cache n56 pré-existait, la gate `builder.OUTPUTS` (`core/context.py:134`) validait le n56 sans jamais générer le n61.
3. **Firmware B1 wlan** : `FIRMWARE = IOS15/"n56/firmware"` (`wlan_4345.py:32`) → pour N61, `native_files(FIRMWARE, N61_APPROVED)` cherchait tempranillo dans le dossier barbera → die au build KC.
4. **Noyaux natifs** : `touch_personality.py:21`, `port_vibration.py:27`, `port_audio15.py:42` pointent `ios15-19H422/n56/kernel.raw` — sur une machine n61-only ce fichier n'existe pas → die. (Le kernelcache `iphone7` est commun n56/n61, mais l'extraction est par-device.)
5. **Tunings** (point 3).
6. **rootfs_entry** (point 2) + **decrypt_iboot** hardcodé `iBSS.n56.RELEASE.im4p` (`tools/extract_ipsw.py:87-93`) → die à l'extraction DFU iBSS/iBEC n61 (fix : board paramétré ; ou copie des fichiers déjà extraits de n61-patcher).
7. wallpapers/icônes : rien à faire — le port 16 n'a pas de patch wallpaper (le fond vient du rootfs D21, comportement identique au n56 prouvé matériel).

**Approximation acceptée à documenter** : `telephony.py:6` fixe le product **0x11 = N56** pour le fallback de table — le n61 (même Mav10/Qualcomm) passera pour un 6 Plus au niveau CommCenter. Risque faible, non vérifiable sans la table 15 ; pas corrigé, garde-fous self-checking au build.

## 6. rootfs_entry manquants (n66/j96/d21) — PAS un problème ✓

Dans le flow ios16, ces profils ne sont **jamais montés** : n66 ne sert que via le DT derived (`n66_dt`), d21 est lu en zip direct (`impl/trustcache.py:20`), j96 n'est pas monté du tout en 16 (le stream est l'image D21, `rootfs/base_stream.py` via `common.py:IMAGES`). `ctx.rootfs_dmg()` ne mourrait (« 未声明 rootfs_entry », `core/context.py:235`) que si on le lui demandait — personne ne le fait. j42d a son entry (`096-56462-077.dmg`, `ports/n61.py:41`) et il **est** monté (`agx.py:17`) ✓. Le seul entry faux était celui du natif n61 (point 2) — corrigé.

## 7. SEP/keys/BAG1 — la chaîne PRÉSERVE le BAG1 actuel, systembag neuf ✓ (pas de BAG1 neuf requis)

Cœur du point, sourcé :
- `patches/lib/systembag.py:18-19` : `PRESERVE_BAG1` — patch binaire de MobileKeyBag 16H88 « 沿用已有 BAG1 包裹材料 » (KBSaveSystemBagHandle, 5ᵉ arg `mov w4,#0 → #1`) ; `systembag.py:164` « 创建 systembag（保留 BAG1） ».
- `ensure_systembag` (`systembag.py:144-183`) : **skip si `/mnt7/keybags/systembag.kb` existe déjà**, sinon création via `MKBKeyBagCreateSystem` avec le framework patché, **BAG1 device conservé** (rien ne le régénère, aucun effacement requis).
- Le flow ios16 **recrée** la Data (`recreate_data` — delete s6, `newfs_apfs -P` avec `require_sep`) → la nouvelle clé volumique est enveloppée dans le **BAG1 actuel** (celui contre lequel votre DataB s6 vivante a été créée cette nuit) → `populate_data` → `ensure_systembag` crée un **systembag NEUF** sur la Data16 neuve.
- **Donc : le systembag J2 de l'ancienne s6 n'est pas réutilisé — il meurt avec le volume supprimé, c'est voulu et sans conséquence. Le BAG1 actuel suffit ; aucune chaîne n'exige un BAG1 neuf.** La condition opérationnelle est le SEP vivant pendant le flow (DFU → ramdisk → `require_sep` avant chaque `-P`/delete chiffré), garantie par refract lui-même.
- SEP firmware : copié depuis donor/s1 vers System16 + Preboot personnalisé (manifest sha1 de l'IM4M) — `independent.py:38-44` ; sepOS 12 conservé avec les shims kernel du PR (`legacy_sep`/`sks_rpc`/`sks_data`/`sep_contract`/`sep_endpoint`/`sep_credential`/`art_wait`/`rtbuddy_legacy`).

## 8. Tests — avant / après

- **Avant correctifs** (dépôt réel, `.venv/bin/python -m unittest discover -s core -p "test_*.py"`) : **128 tests OK, 8 skipped** ; module n61 : 12 tests, **4 skipped** (touch/wlan/thermal/baseband « faute d'IPSW ») — précisément les 4 qui auraient validé les données matérielles. Jamais booté, jamais testé contre du vrai.
- **Après correctifs + données réelles** (scratch : IPSW n61 12.5.8 + dmg D21 + noyaux réels) : **130 tests OK** (128 + 2 nouveaux), module n61 **14/14 passent, 0 skip** — dont `test_thermal_n61_embed_and_validate` sur le **vrai** ThermalMonitor n61 + vrai thermalmonitord D21, `test_touch_personality_n61` sur le vrai noyau iphone7, `test_wlan_4345_n61_tempranillo` sur les vrais tempranillo extraits par le pipeline corrigé, `test_baseband_donor_firmware_root` avec les vrais fichiers Mav10 de l'IPSW n61.
- **Diff final sur copie vierge** (`git apply --check` OK, arbre post-apply byte-identique au tree testé) : **130 OK, 8 skipped** — mêmes skips environnementaux qu'avant (4 decmpfs host + 4 faute de cache IPSW sur machine sèche).

Données PR vérifiées au passage (contre les binaires réels — le PR est **correct** sur ces points, je le dis parce que je les ai soupçonnées à tort) :
- `N61_APPROVED`/`N61_LENGTHS` (`j96/wifi.py:36-41`) = les digests/longueurs **originaux du hashstore J42d tvOS 16.6** (dump du noyau réel : tempranillo.trx `3ba18c1f…`/513155 — même payload que barbera.trx, clmb `6dbc2bd9…`/5519, txcb `7a17d8fb…`/310) — ce sont les valeurs *anciennes* que `adapt()` vérifie avant d'écrire les nouveaux digests iOS 12 (réels : trx `bc607420…`/514173, clmb `d5ce5a59…`/5519, txcb `f52fa3d2…`/310 — présents dans le hashstore du noyau iphone7, `check_native` OK).
- Thermal : le ThermalMonitor 16H88 est **un seul binaire partagé n56/n61** (sha `e183e798…` = `NATIVE_SHA256` de `thermal_import/build.py:28` ; classe N61 `tmc29ddb0083b9eadb1a52772aebe779c7`, site compare `a9468752…` + `b.ne` à 0x13154, product 0x43a35 — tout vérifié dans le binaire de l'IPSW n61) → le garde `sha(native) != NATIVE_SHA256` du PR **passe tel quel pour N61**, pas de fix.

---

## Corrections indispensables avant flash (toutes dans `j3-pr24-fixes.diff`, par ordre de risque boot)

1. **DT natif n61** (inputs native-paramétriques + `n61_dt` + dt/base ios16 & ios15 + gate `OUTPUTS_FOR`) — sans : DT iPhone 6 Plus sur iPhone 6, tactile mort.
2. **Génération d'inputs n61** (`generate_for` via `ctx.native`) — sans : die au premier `init` (profil `n56` inexistant) ou cache n56 réutilisé en silence.
3. **Tunings → `ipsw:n61:`** + retrait de la whitelist — sans : die overlay/snapshot (leçon J2, déjà vécu).
4. **Wlan/noyaux natifs par modèle** (`wlan_4345`, `touch_personality`, `port_vibration`, `port_audio15`, plombage `kc/ports.py`) — sans : die au build KC (fichiers n56 absents sur machine n61).
5. **`rootfs_entry` n61 (038-87263-058)** + fallback thermal par profil — sans : die `mount_rootfs(native)`.
6. **`decrypt_iboot` board n61** (`tools/extract_ipsw.py` + `core/context.py`) — sans : die à l'extraction DFU iBSS/iBEC.
7. **Ramdisk port 2224** (défensif, leçon J2 ghost 2222).

## Corrections optionnelles / assumées

- `telephony` product 0x11 (N56) pour le n61 : approximation documentée (baseband identique Mav10/Qualcomm), pas de donnée de référence pour faire mieux, gardes self-checking.
- Wallpapers/icônes D21 : identiques au n56 prouvé matériel — rien à faire.

## Blockers du jour J (opérationnels, hors code)

1. **Supprimer les volumes `SystemB` (s4) et `DataB` (s6)** avant l'install (refract refuse les volumes au nom étranger — cf. point 4) : dans le ramdisk, `/sbin/apfs_deletefs /dev/disk0s1s4` puis `...s6` (SEP vivant), ensuite `slots identify`. C'est le remplaçant du 13.7, irréversible.
2. **`--slices 4/6` obligatoire** (sinon refract viserait s5/s7 ; s5 = l'orpheline au key mort, s7 = ENOSPC).
3. **Copier `iPhone_4.7_12.5.8_16H88_Restore.ipsw`** (présent dans `n61-patcher/ipsw/`) dans `refract/ipsw/`, et idéalement `iBSS.n61.patched` + `iBEC.n61.dec` (présents dans `n61-patcher/ipsw/cache/derived/extracted/n61ap_ios12/`) vers `refract/ipsw/cache/derived/extracted/n61ap_ios12/` — sinon extraction DFU au premier `init` (fonctionne avec le fix).
4. `extract-im4m` en début de flow (state/n61 est vide) — `all` le fait.
5. **Disque Mac : ~8,7 Go libres** — l'install extraira ~4,7 Go de dmg D21 en cache + les derived : ça passe, juste. Nettoyer avant si possible.
6. Donor snapshot : **non requis** pour cette install (s1 n'est jamais écrit ; les lectures se font sur le s1 vivant, iOS 12 intact).

## Ce qui reste non prouvé (honnêteté)

- `hashstore_patch.adapt()` branche N61 (storage 0xc0, clones 0x70/0x88) : jamais exécutée — elle exige la chaîne KC complète du 16 ; self-checking (elle meurt proprement si la cave n'est pas libre), se validera au build du jour J.
- `telephony` 0x11 et le boot réel J42d+n61 : seul le premier boot dira. Rails de secours inchangés : restauration Finder 12.5.8, re-DFU + `boot` seul.
