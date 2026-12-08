# RAPPORT-SINGLEBOOT — suppression d'iOS 12 après validation du mix 18 : dossier de décision (n61, 16 Go)

**Mission mix18-SINGLEBOOT.** Date : 8 décembre 2026. Statut : **dossier de décision — AUCUNE action sur le téléphone,
aucune écriture, aucun téléchargement** (disque Mac ~12 Go libres au moment de la mission, préservés).
Méthode : lecture intégrale du flow (`repos/refract`, branche `j3-n61-ios16`, commit `9b6fbe8`) + mesures existantes
(`notes/j3-install.log` tables Phase 2/j3, `mix18/storage/RAPPORT-STORAGE.md`, `mix18/compat/RAPPORT-COMPAT.md`,
`mix18/uimem/RAPPORT-UIMEM.md`, `mix18/m0/RAPPORT-M0.md`) + re-compte arithmétique du modèle storage (§4).
Chaque claim est ancré `fichier:ligne` ou marqué **[H]** (hypothèse à confirmer au M3/M4).

---

## 0. Verdict en une page

**GO technique conditionnel.** La suppression des volumes iOS 12 (s1 + s2 + s5) après validation matérielle du
mix 18 est **techniquement saine et rentable** : +4,54 Gio récupérés, budget slots 10,36 → **14,90 Gio**, marge
≥ 1 Gio du propriétaire **atteignable pour la première fois** (pire cas 1,19 Gio avec le système quasi-stock).
La chaîne de boot du mix 18 ne dépend **à aucun moment** de s1/s2 (boot tethered RAM-only, SEP chargé par iBEC
depuis la zone firmware ASP). Le pipeline **anticipe déjà le monde « s1 écrasé »** via le snapshot donor
(`core/donors.py`, `ctx.donor_dir`) : il ne reste que **3 patchs obligatoires** (~30 lignes) pour tolérer
« s1 **supprimé** », plus un outil de suppression hors-pipeline (le précédent `outils/phase2_deletefs.py` fait
modèle), plus le gardien d'UX `boot 12` qui meurt par conception (c'est le but).

**Les 4 conditions non négociables du GO** (checklist complète §5.2) : (1) mix 18 validé matériellement sur les
critères exacts ; (2) **snapshot donor pris, vérifié, sauvegardé hors du repo** — il n'existe pas encore
(`state/n61/donors/` absent) et il devient après suppression la SEULE source des matériaux natifs
(SEP, bbticket/sbl1 baseband, factorydata, Wi-Fi…) ; (3) les 3 patchs pipeline appliqués et testés en ramdisk
(identification/`slots identify` doit survivre à s1 absent) ; (4) procédure de récupération DFU répétée
à froid (§3) et IPSW 12.5.8 toujours signé vérifié le jour J.

---

## 1. Livrable 1 — Inventaire des volumes + espace récupérable

### 1.1 La table mesurée (j3-install.log:4519-4526, parseur du flow, blocs bruts)

| Slice | Volume | Rôle APFS | Chiffré | Utilisé | Nature | Destin single-boot |
|---|---|---|---|---|---|---|
| s1 | System | 0x0 | non | **4,04 GiB** | SystemA iOS 12.5.8 stock (16H88) | **SUPPRIMÉ** après GO |
| s2 | Data | 0x0 | **oui** | **512,15 MiB** | DataA iOS 12 (systembag + données) | **SUPPRIMÉ** après GO |
| s3 | Baseband Data | **0x80** | non | **788 KiB** | données **mutables du firmware radio** | **CONSERVÉ — intouchable** |
| s5 | DataB | 0x0 | oui | 20 KiB | orpheline (clé perdue, BAG1 régénéré) | SUPPRIMÉ (nettoyage, gain nul) |
| s4/s6 | System/Data du mix (16-1 aujourd'hui, 18-x demain) | 0x1/0x40 | s6 oui | 8,10 GiB + 623 MiB (j3:4851,4853) | le système qui tourne | **INTOUCHÉ** |

Conteneur : 3 906 239 blocs × 4 KiB = **14,90 GiB** (j3:4520 « 容量 14.90GiB » ; 14.md:66). APFS à espace
partagé : « récupérer » = rendre les blocs occupés au pool du conteneur.

**Total récupérable = s1 + s2 + s5 = 4 137 + 512,15 + 0,02 MiB = 4 649,17 MiB = 4,54 Gio**
(le « +4,55 Gio » de la mission arrondit la même chose). **Nouveau budget slots = 14,90 − 0,77 MiB (s3 conservé)
≈ 14,90 Gio**, contre 10,36 Gio en dual-boot (14,90 − 4,04 − 0,50 − 0,001 − 0,00002) : **delta +4,54 Gio**.

### 1.2 s1 : ce qui compte EXACTEMENT pour le pipeline (et rien d'autre)

Le contenu qui compte est **borné par la donor whitelist** `patches/n61/donor_whitelist.py:8-26` — 14 entrées,
copiées intégralement dans `state/n61/donors/<ECID>/` par `slots snapshot` (`core/donors.py:117-147`,
manifest sha256 par fichier, `donors.verify()`) :

| Entrée whitelist | Rôle pipeline (lecture du code) | Consommateur |
|---|---|---|
| `System/Library/CoreServices/SystemVersion.plist` | **gate d'identité** : `verify_device_system` (`core/context.py:262-284`) compare le build à `native.build` (16H88). Appelé par `core/installation.py:63` (prepare) et `core/overlay.py:98,105` (avant chaque source `device_s1`) | install + overlays |
| `usr/standalone/firmware/sep-firmware.img4` | **SEP natif** : `ensure_sep` (`core/ramdisk.py:419-447`) le charge via `seputil --load` quand le SEP n'est pas vivant (sessions ramdisk) ; cf §2.2 | ramdisk/volumes/identify |
| `usr/local/standalone/firmware/Baseband/Mav10` | firmware baseband **+ fichiers personnalisés** `bbticket.der`/`sbl1.mbn` — « bbticket.der et le sbl1 final doivent être pris de l'appareil/快照 au moment de l'installation » (`patches/n56/shared/impl/rootfs/baseband_firmware.py:4-6,26,59,85`) ; le sbl1 de l'IPSW 16H88 n'est PAS la version personnalisée | `rootfs.baseband_firmware` |
| `usr/share/firmware/wifi/C-4345__s-B1` | firmware Wi-Fi n61 | `b1_firmware` |
| `usr/share/firmware/multitouch/N61.mtprops` | multitouch ; sert aussi à `native_device` pour deviner le modèle depuis le snapshot (`core/native_device.py:33-38`) | `n56_model_files` |
| `System/Library/LaunchDaemons/com.apple.jetsamproperties.N61.plist` | tuning jetsam | `jetsam.py` |
| `System/Library/Frameworks/MediaToolbox.framework/N61`, `ACTFramework.framework/N61` | ressources modèle | `n56_model_files` |
| `System/Library/ProductDocuments/RegulatoryImages` | images réglementaires | `n56_model_files` |
| `System/Library/Watchdog/ThermalMonitor.bundle/*` | modèle thermique N61 (classe tm+md5 greffée, j3-prep) | `thermal.py` |
| `System/Library/Caches/com.apple.factorydata` | données d'usine (activation) | `factorydata.py` |
| `usr/sbin/BlueTool`, `usr/sbin/bluetoothd` | binaires BT natifs | `bluetoothd.py` |

Toutes les sources `device_s1:` des patches passent par `SourceOverlay.apply` (`core/overlay.py:96-106`) :
**avec `ctx.donor_dir` set, elles lisent le snapshot et ne montent jamais s1** (grappe vérifiée par grep
exhaustif : `factorydata.py:10`, `n56_model_files.py:22-28`, `b1_firmware.py:26`, `baseband.py` ios13/16,
`bluetoothd.py`, `camera_config.py` — toutes dans la whitelist). **Le mount natif ro** n'existe qu'en mode
non-snapshot : `core/context.py:274`, `core/installation.py:59`, `core/overlay.py:99`,
`core/ramdisk.py:428`, `core/donors.py:123,215`, `patches/n56/ios16/impl/rootfs/common.py:90`.
`Library/Audio/Tunings/N61` n'est **pas** dans la whitelist (leçon J2 : le boot stock iOS 12 purge `/Library`
du volume système ; lu depuis l'IPSW à la place — `j3-pr24-review.md:36`, `n56_model_files.py:37-45`).

**Le reste de s1 (~4 Go d'userspace iOS 12) ne compte pour RIEN dans le pipeline.** Le snapshot complet tient
sur le Mac (le Mav10 ≈ 55 MiB domine, cf. j3 log 51 MiB qdsp6sw.mbn déjà envoyé ; total estimé ~80-100 MiB).

⚠ **Constat d'état** : `state/n61/donors/` **n'existe pas** — aucun snapshot n'a jamais été pris (jamais
nécessaire : j3 n'a pas écrasé s1, `system_binding` `refract.py:201-218` ne l'exige que si la cible est s1 ou
si s1 n'est plus le 12 stock). **C'est la précondition n°1 du single-boot** : `slots snapshot` puis
`slots verify` puis copie hors repo (`state/` est gitignoré, `.gitignore:/state/`).

### 1.3 s3 Baseband Data : pourquoi INTOUCHABLE — mécanisme précis

- **Ce que le flow en fait : rien, par convention et par code.** `core/slots.py:211-212` :
  `protection(3)` → `{"format": False, "delete": False, "why": "基带数据，永不格式化、不删除"}` —
  l'interdit est **encodé dans le pipeline** ; `core/volume_identify.py:48-49` ne le monte jamais
  (« 基带数据（约定，不挂载） ») ; checklists J2/J3 (« jamais écrit : s1, s2, s3, s5 », `J3-runbook.md:30`).
- **Ce qu'il est** : le volume APFS de rôle `Baseband` (0x80) — la référence Apple (*Apple File System Reference*,
  table des rôles de volume : le volume Baseband « contains mutable data », « used **by the radio firmware** »).
  C'est le stockage mutable **consommé par le firmware radio lui-même**, pas un simple dépôt de fichiers.
- **Ce qu'une restauration Finder lui fait** : `restored` (le démon d'installation du ramdisk Apple) **repartitionne/efface
  le stockage, crée les conteneurs APFS, streame le rootfs, flash le baseband et le SEP, installe le ticket**
  (mécanisme standard documenté, cf. analyse restore/vectree). Donc **oui : la restauration reconstruit le
  conteneur entier** — c'est exactement pourquoi le projet l'utilise comme « reset nucléaire → conteneur propre »
  (`notes/J2-runbook.md:83`) — et **le baseband re-provisionne s3** : le volume est recréé vide par `restored`
  et repeuplé par la pile radio (données **mutables** par définition). La calibration RF d'usine et l'IMEI
  vivent dans le flash/NVRAM **du baseband lui-même** (ils survivent à toute restauration ; on ne les perd qu'en
  corrompant le flash baseband — le « brick baseband »), pas dans le conteneur APFS.
- **Verdict honnête** : mécaniquement, s3 est recréé par toute restauration Apple. Mais **le pipeline ne sait
  pas le reconstruire** et une suppression hors restauration est **non testée** sur un frankenbuild où
  CommCenter/basebandd tournent avec des greffes. Gain : **788 KiB**. Décision : **on ne le touche pas, jamais** —
  le coût de l'information (téléphonie sur le seul téléphone) est sans commune mesure avec le gain.

### 1.4 s5 l'orpheline (et pourquoi elle est si petite)

s5 = DataB de l'ère n61-patcher dont la **clé volumique est enveloppée dans le BAG1 d'avant l'« Effacer contenu
et réglages » d'iOS 12** : BAG1 régénéré → clé orpheline → `mount EPERM` à vie (prouvé, `outils/s5-surgery.py`
docstring ; `volumes.json` : « 无法挂载（加密）：Die »). Vide (20 KiB), elle ne gêne ni l'allocateur ni l'identify
(J3 l'a prouvé). En single-boot on peut la **supprimer** (nettoyage NXSB, gain nul) via `apfs_deletefs` —
SEP vivant requis (volume chiffré, `delete_slice` `core/slots_device.py:102-120`) — ou la **reformater**
(`slots format s5` → `wipe_slice` = suppression + reconstruction d'une vide chiffrée contre le BAG1 actuel,
`core/slots_device.py:77-100`). Recommandation : suppression simple, un volume de moins dans le conteneur.

### 1.5 Ce que s2 emporte avec elle (documenté pour le verdict)

s2 = DataA chiffrée : données utilisateur iOS 12 + **le systembag des 12** (`keybags/systembag.kb` à la racine
Data, même layout que celui des 16 mesuré au j3 : `N56_CREATE_BEGIN … /mnt7/keybags/systembag.kb`,
j3:4835+). Sa suppression n'a **AUCUN effet sur le mix 18** : Data18 a son propre systembag créé par le flow
contre le **BAG1 device-global** qui vit dans l'EffaceableStorage (pas dans s2 — et la création de systembag
préserve BAG1, `docs/n56/13.md` : « 保留现有 BAG1 包裹材料…否则会替换设备全局的 EffaceableStorage 记录 »).
**Conséquence assumée** : le rollback iOS 12 ne se fait plus QUE par restauration Finder complète (§3) —
et « boot 12 » (`core/boot12.py`, `rd=disk0s1s1`) meurt par conception.

---

## 2. Livrable 2 — Patches pipeline pour un mode sans SystemA : cartographie exacte

### 2.1 L'architecture a déjà le mode « s1 écrasé » : le snapshot donor

Le design documente le cas **« s1 écrasé »** partout (`core/context.py:73` : « 覆盖 s1 之后必须使用快照 ») :

- `refract.py:201-218 system_binding` : **le gate de remplacement existe déjà** — pour tout stage device,
  si la cible est s1 **ou si s1 n'est plus le 12 stock** (`slots.content_of(state,1) != "12 Sys"` → vrai aussi
  après suppression), un snapshot donor **valide est exigé** (die sinon), et `ctx.donor_dir` est propagé.
  L'« identité du slot/SEP » remplace l'identité du SystemA : `verify_device_system` (`core/context.py:265-271`)
  lit `SystemVersion.plist` **dans le snapshot** (build 16H88 vérifié) au lieu de monter s1.
- `core/installation.py:56-63` : `prepare()` saute le montage natif si `donor_dir` est set ✓ ;
  `core/overlay.py:96-106` : les `device_s1:` deviennent `donor:` ✓ ; `common.py:88-95 system_a()` : snapshot
  d'abord ✓ ; `core/native_device.py:31-38` : modèle déduit du mtprops du snapshot ✓.
- `core/donors.py:212-243 refresh_if_stale` : compare les fichiers **personnalisés** du snapshot
  (`PERSONALIZED` = sep-firmware.img4, bbticket.der, sbl1.mbn — `donors.py:205-210` : changés à chaque flash ;
  « 旧 SEP 固件让 seputil --load 直接内核崩溃（实机），旧的基带票据让基带起不来 ») avec s1 **tant qu'il existe** ;
  « iOS 12 已删（s1 读不到这些文件）时沿用现有快照 » — s1 absent = on garde le snapshot tel quel.

### 2.2 Ce qui casse quand s1 est SUPPRIMÉ (pas seulement écrasé) — 3 points

La différence écrasé/supprimé : **le montage de `/dev/disk0s1s1` échoue** (`mount_apfs` sur un device inexistant →
die). Trois points exacts, tous sur le chemin « session ramdisk avec SEP à charger » :

| # | Localisation | Code actuel | Panne si s1 supprimé | Patch proposé |
|---|---|---|---|---|
| **P1** | `core/ramdisk.py:427-428` (`ensure_sep`) | `if b"/mnt1" not in mount: mount_install_volume(native, "/mnt1", ro=True)` **avant** de choisir la source (s1 → snapshot → IPSW) | die au montage, **avant** d'arriver aux branches snapshot/IPSW qui existent déjà | prober `ls /dev/disk0s1s1` (ou tolrérance du mount) ; volume absent → sauter direct aux branches `donor_firmware`/`_build_sep_firmware`. ~10 lignes |
| **P2** | `core/ramdisk.py:454-467` (`_load_sep_from`) | staging du firmware sur un volume APFS **inscriptible** : /mnt6//mnt7, sinon le System du slot, **sinon « emprunter s1 »** (`mount -u -w /mnt1`, cas des sessions device sans slot : `slots identify/format/delete`) | die au remontage de s1 | stage sur **RAM-disk** (`hdik ram://8192` + `newfs_hfs`, le mécanisme déjà prouvé par l'outil LLB `core/llb.py:60-67`). ~12 lignes |
| **P3** | `core/donors.py:215` (`refresh_if_stale`, appelé à chaque run par `core/flow.py:124`) | `session.mount(system_slice, "/mnt1", ro=True)` inconditionnel ; le `return False` de secours (:218-220) ne vaut que pour « fichiers illisibles », pas « volume absent » | die au montage à chaque `_need_ramdisk` | mount tolérant (check=False) ; échec → `return False` (sémantique voulue par le commentaire). ~6 lignes |

**Pourquoi c'est tout.** Grep exhaustif des montages natifs (`mounts"]["native"]`, `/mnt1`, `disk0s1s1`) :
`context.py:274` (snapshot-first ✓), `installation.py:59` (skip si donor ✓), `overlay.py:99` (branche non-donor
jamais prise, le gate `system_binding` interdit d'y arriver ✓), `ramdisk.py:428` (**P1**), `ramdisk.py:465`
(**P2**), `donors.py:123` (`snapshot_device` — ne peut tourner que pendant que s1 existe, par construction),
`donors.py:215` (**P3**), `common.py:90` (snapshot-first ✓), `slots_device.py:137` (wrapper du précédent).
Le stage ramdisk lui-même (`flow.ramdisk` → `rd.boot`) n'a **aucune** dépendance s1 (chaîne gaster→iBSS→iBEC→
ramdisk, `tools/SSHRD_Script/sshramdisk/` pré-construit ✓), ni `extract-im4m` (LLB en zone ASP, `core/llb.py`),
ni `volumes`/`rootfs`/`patch-rootfs`/`build`/`boot` (une fois P1-P3 en place et donor_dir set).

### 2.3 `_build_sep_firmware` : le repli IPSW existe-t-il et marche-t-il pour n61 ?

**Oui, il existe et il est prouvé — sur n56, matériel réel.** `core/ramdisk.py:388-417` : lit dans l'IPSW
**natif du target** (`ctx.ipsw_input(ctx.native)` → pour n61 : `iPhone_4.7_12.5.8_16H88_Restore.ipsw`,
présent sur disque, 3,03 Go, `ipsw/`) le membre `SEP` du `BuildManifest.plist` **pour le DeviceClass du
modèle** (`n61ap` — l'IPSW 4,7" n61 en a un, c'est celui d'où sortent aussi iBSS/iBEC et le DT), puis
personnalise avec l'IM4M local : `img4 -i im4p -o out -M IM4M -T sepi`. Preuve d'usage réel :
`docs/n56/13.md` (« 若 s1 中没有已个性化的 sep-firmware.img4，从本机 N56 12.5.8 IPSW 提取 sepi、用本机 IM4M
包装…**该 SEP fallback 已在从 DFU 全新引导 ramdisk 后成功用于 rootfs-finalize** »). Limites documentées :
c'est un repli **SEP** ; il ne remplace pas bbticket/sbl1 (baseband), qui exigent le snapshot (§1.2).

### 2.4 Le donor snapshot : impact de sa « disparition » et sa préservation

Sans snapshot ni s1 : le mix **déjà installé** continue de tourner (boot, SEP par iBEC, baseband déjà greffé
dans son System). Mais **toute ré-installation** perd : Mav10+bbticket/sbl1 (baseband mort),
factorydata (activation), firmware Wi-Fi B1, mtprops, thermal/factorydata N61 → le ré-installeur produirait
un système amoindri. **Le snapshot est donc l'actif critique post-suppression** : à prendre AVANT (s1 vivant,
fichiers personnalisés actuels), vérifier (`slots verify` = sha256 par fichier), et **sauvegarder hors du repo**
(`state/` gitignoré). Règle de cohérence maintenue par le code : si une restauration Finder survient plus tard,
s1 revient avec de NOUVEAUX fichiers personnalisés → `refresh_if_stale` détecte et régénère le snapshot
(ce mécanisme devient inopérant après suppression — d'où P3, qui le rend non-fatal au lieu de die).

### 2.5 Impact de la disparition du donor snapshot source (s1) sur l'identify et le bookkeeping

- `slots identify` après suppression : `identify_all` (volume_identify.py) liste ce qui existe — s1/s2 absentes
  = absentes de la table ✓ ; mais le probing **deep** des Data chiffrées exige le SEP (volume_identify.py:70-72
  `require_sep`) → **P1+P2 requis** pour que `slots identify` survive.
- Bookkeeping `volumes.json` : `record_identification` (`core/slots.py:345-362`) retire les clés de `content`
  disparues **sauf** celles d'`ORIGINAL_CONTENT` (s1/s2/s3) → s1/s2 resteraient affichées « 12 Sys/12 Data »
  (cosmétique), et `free_slices` (slots.py:198-204) continue de réserver 1/2/3 → `slots new` ne réutilisera
  jamais s1/s2. **Sans conséquence pour le single-boot** (le mix18 reste sur son slot). Nettoyage optionnel
  `mark_formatted(1/2/5)` (slots.py:294-302) ou édition d'état documentée.
- `protection()` (slots.py:209-218) : s1/s2 `delete=False` « 原机分区…不可删除 » → **la suppression elle-même
  est hors-pipeline par design** (comme la Phase 2 de j3 l'a été) : c'est l'outil dédié qui la fait (§5.3).

### 2.6 Taille et risque du changement

| Composant | Fichiers touchés | Lignes estimées | Risque |
|---|---|---|---|
| P1 ensure_sep tolérant | `core/ramdisk.py` | ~10 | **faible** — les branches de repli existent déjà ; le patch ne fait que sauter un montage impossible |
| P2 staging RAM-disk | `core/ramdisk.py` | ~12 | **faible-moyen** — mécanisme RAM-disk prouvé (llb.py) ; ne concerne que les sessions device sans slot |
| P3 refresh_if_stale tolérant | `core/donors.py` | ~6 | **faible** — préserve exactement la sémantique du commentaire existant |
| Outil suppression `outils/singleboot_deletefs.py` (jamais exécuté dans cette mission) | nouveau, clone de `phase2_deletefs.py` | ~150-200 | **moyen** — écriture irréversible ; mitigé par gates (noms de volumes attendus, snapshot vérifié, slot 18 installé, tables avant/après) |
| Gardes optionnelles : refus `boot 12` si s1 absent (`core/boot12.py`), nettoyage état s1/s2/s5, mention « singleboot » dans `slots list` | `boot12.py`, `slots.py`/outil état | ~20 | **nul** (UX/état) |

**Total pipeline obligatoire : 2 fichiers, ~28 lignes.** Tout se teste **sans toucher au téléphone** :
le dry-run + une session ramdisk sur l'état actuel (s1 vivant) ne prouve pas le chemin s1-absent, mais le
comportement P1-P3 peut être vérifié en simulant (`REFRACT_DONORS` + slice fictif) et surtout **le jour J,
la suppression est l'avant-dernière action, suivie immédiatement de `slots identify`** qui exerce P1+P2+P3
en conditions réelles avant tout autre usage.

---

## 3. Livrable 3 — Procédure de récupération DFU post-suppression (pire cas)

Préambule de cadrage : après suppression, le téléphone **n'a plus de système bootable seul** — par conception.
Deux mécanismes de sauvetage coexistent : **(a) le tethered** (gaster/checkm8 → chaîne de boot du mix 18,
RAM-only, §3.4) et **(b) la restauration Finder 12.5.8** (réinitialisation totale, §3.2). Le premier sauve
l'installation, pas le second.

### 3.1 Entrée DFU (le geste, prouvé J0-J3)

Câble USB ↔ Mac, téléphone éteint ou en n'importe quel état : **Power+Home ~8-10 s** (reset matériel),
**lâcher Power, garder Home ~5 s**, lâcher → écran noir = DFU. Vérifications : `irecovery -q`
(CPID `0x7000`, MODEL `n61ap`), `system_profiler SPUSBDataType` → « Apple Mobile Device (DFU Mode) »
PID `0x1227` (hote-gonogo §2.2). Si `llb dfu` a été appliqué le jour J (§5.3, option recommandée),
**un simple power-on tombe directement en DFU** — le combo reste le repli universel (il marche depuis tout
état, y compris écran noir sans LLB lisible : le SecureROM (BootROM, immuable) écoute toujours l'USB).

### 3.2 La restauration Finder 12.5.8 — ce qu'elle reconstruit exactement

**Disponibilité** : 12.5.8 est la version **terminale** de l'iPhone 6 — Apple ne signe que la dernière version
disponible par appareil (« Apple normally keeps signing open for the latest release only »), donc le 12.5.8
reste installable indéfiniment ; le projet l'a vérifié empiriquement (« 12.5.8 signé, vérifié ce soir »,
J2-runbook:39). IPSW local déjà présent (`repos/refract/ipsw/iPhone_4.7_12.5.8_16H88_Restore.ipsw`, 3,03 Go,
sha1 non nécessaire : restauration vérifiée par Apple) ou re-téléchargeable via
`https://ipsw.me/` / l'API (notes/zips-retires-manifest.md, « URL de re-téléchargement… fichiers IPSW stock Apple »).
Vérif jour J : statut de signature sur ipsw.me (checklist §5.2).

**Procédure** : DFU (§3.1) → Finder/iTunes voit l'appareil en mode récupération → **Restaurer** (avec IPSW
local via ⌥-clic → « Restaurer » si on veut éviter le téléchargement, sinon Finder va le chercher chez Apple).
Durée type ~15-30 min. Ce que `restored` reconstruit, dans l'ordre du mécanisme Apple :

1. **Effacement/repartitionage du stockage** : la partition données est reformatée → **le conteneur APFS
   entier est reconstruit** (c'est le « reset nucléaire → conteneur propre » de J2-runbook:83) : toutes les
   slices (s1-s8) disparaissent, y compris **le slot du mix 18** (System+Data+systembag+données → perdus) ;
2. **Volumes neufs** : System (rootfs IPSW 12.5.8), Data, **Baseband Data** (rôle 0x80 recréé, repeuplé par la
   pile radio — §1.3), rôles réécrits ;
3. **Flash baseband** (bbfw MDM9625 du IPSW) **+ SEP** (sepOS 12.5.8) + LLB/iBoot de la zone firmware ASP ;
4. **Nouvel APTicket** installé → ⚠ **toute la chaîne de boot locale est à re-fabriquer** : le flow le gère
   (`extract-im4m` à re-exécuter, backup LLB actualisé — le code l'écrit : `core/llb.py:97` « 刷机后 onboard
   APTicket 变化，所有启动组件用 -M 签名；务必先 extract-im4m », et `flow.extract-im4m` l'enchaîne dans `all`).

**Après restauration, re-install du 18** (le runbook jour-J du mix 18, à venir — équivalent de
`notes/J3-jourJ-procedure.md` pour le mix) : DFU → ramdisk → `extract-im4m` (ticket neuf) → le flow détecte le
snapshot donor périmé (fichiers personnalisés neufs sur le s1 fraîchement restauré) et **le régénère
automatiquement** (`refresh_if_stale`) → `slots identify` → install mix 18 sur slot neuf → boot → validation M4.
La restauration est donc **le chemin de retour complet** : elle remet le téléphone dans l'état « usine » d'où
tout le ladder est re-jouable.

### 3.3 Cas « échec mi-install du 18 » (téléphone en ramdisk, slices cassées)

Symptôme typique : ENOSPC/timeout en plein stream (le précédent j3 : reprise post-ENOSPC avec 18 checkpoints
sautés, boot OK — la machinerie de reprise est **prouvée sur ce matériel**). Le téléphone est en ramdisk SSH
(port 2224, alpine), les slices du slot 18 sont dans un état quelconque. **Procédure** (c'est le comportement
du flow, pas une improvisation) :

1. Ramdisk vivant ? `tools/SSHRD_Script` iproxy 2224 + SSH ; sinon DFU → `refract.py ramdisk` ;
2. **SEP vivant** : `seputil --ping` → sinon **power-cycle + re-ramdisk** (leçon J2 : SEP reset, `newfs_apfs -P`
   silencieux-qui-pend ; ne jamais insister) ;
3. Nettoyage chirurgical du slot cassé : `refract.py slots format sN` (System) + format de la Data
   (suppression + reconstruction vides, rôles réécrits, `wipe_slice`), ou ré-install directe
   (`slots install 18-x` fait `volumes` = Data détruite+reconstruite, System écrasé, `core/flow.py:131-152`) ;
4. Reprise : les checkpoints sont nettoyés par `volumes`/`rootfs` (flow.py:275-282), le stream repart de zéro
   sur volumes propres ;
5. Si le disque Mac a causé l'échec (précédent j3 : hdiutil/ENOSPC côté Mac) : détacher les montages orphelins
   (`hdiutil info -plist`), libérer, reprendre.

**Tant que s1 existait, ce cas avait un filet (boot 12). En single-boot, le filet est §3.2** — ce qui est
également vrai pendant l'install : la restauration Finder reste disponible depuis n'importe quel état ramdisk
(power-cycle → combo DFU → Finder), elle est juste plus coûteuse (tout est perdu, ~1 h de re-install).

### 3.4 Cas « brick soft complet » (plus rien ne boote, écran noir, LLB douteux)

« Soft » = le matériel répond : le **BootROM est immuable** et **checkm8 ne grave rien** (preuve code :
`gaster pwn` = 4 stages de transfers de contrôle USB → payload **SRAM** ; le patch de signature est en
**mémoire** d'iBoot ; « Rien n'est gravé : au reboot, tout disparaît » ; grep `nand|flash|ipsw|restore`
dans gaster.c = **0 résultat** — hote-gonogo §3). L'échec d'exploit le pire = iBoot DFU panique → écran noir →
on **re-entre en DFU** (§3.1) et on recommence. Procédure brick soft :

1. Combo DFU (10 s) → `irecovery -q` : appareil vu ?
   - **Oui** → gaster pwn → ramdisk → diagnostique (`llb status`, table volumes, fsck) → réparation ciblée
     (LLB `restore` depuis le backup `state/n61/llb/<ECID>/llb.img4`, slices, etc.) ;
   - **Non** → câble/port/charge : reset matériel prolongé (Power+Home 15-20 s), autre câble, autre port ;
2. Si l'état est inextricable : **§3.2 (restauration Finder)** — le seul chemin qui repart d'un état
   maîtrisé quoi qu'il arrive.

### 3.5 Ce que DFU ne sauve PAS (honnêteté, la leçon du projet)

- **Les données.** Aucun de ces chemins ne préserve le contenu du téléphone : une restauration Finder détruit
  System **et** Data de tous les slots. Le Data18 (apps, caches, comptes) est perdu dans tout scénario de
  récupération sérieux — le critère YouTube se re-valide, pas les données.
- **Le SEP et l'EffaceableStorage.** Le SEP physique (sepOS flashé) et les enregistrements effaceables
  (BAG1, keybags) sont des zones que le pipeline **ne sait pas reconstruire** — il ne sait que les **préserver**
  (13.md : la création de systembag préserve BAG1 ; les plists `KeyBagKeys` ne sont jamais régénérées
  hors restauration). Une écriture malheureuse là (hors des chemins du flow) n'est réparable par **aucun** DFU.
- **Le flash baseband.** Le baseband (MDM9625 + sa calibration/IMEI dans son propre flash/NVRAM) est la
  **seule zone vraiment interdite** : un flash bbfw interrompu peut le corrompre (« brick baseband »,
  « Searching… » à vie) et ni DFU ni Finder ne réparent un baseband mort — c'est exactement pourquoi s3 et
  les fichiers personnalisés (bbticket/sbl1) sont verrouillés (§1.2-1.3). **DFU ne touche pas au baseband** :
  gaster pwn n'a aucun chemin d'écriture NAND/flash (§3.4).
- **La zone LLB/firmware ASP.** Le pipeline y écrit (llb dfu/restore) avec triple garde (backup, même ticket,
  readback vérifié, `core/llb.py:158-168`) — mais une corruption raw de cette zone ne se répare pas en DFU ;
  seulement par restauration (qui re-flash LLB/iBoot) — et seulement si le SecureROM, lui, reste sain.
- **Le matériel.** NAND fatiguée (16 Go usée), SoC, alimentation : hors de portée de tout logiciel.
  Le « DFU récupérable à 100 % » du projet signifie : **tant que BootROM+USB+flash baseband+SEP répondent**,
  on peut toujours soit re-booter tethered, soit restaurer. C'est une hypothèse matérielle, pas une garantie.

---

## 4. Livrable 4 — Le plan de coupes avec +4,54 Gio : re-compte du budget single-boot

### 4.1 Le modèle (réutilisé tel quel de RAPPORT-STORAGE §2.3/§3, mêmes entrées M0)

System18 vanilla (après `.symbols` du flow) = **11,56 Gio central [10,96-12,13]** ; Data18 = **1,81 Gio
central [1,55-2,15]** ; coupes 18 [H] du §3.2 du rapport storage : LinguisticData 685 [580-790], RequiredByOs
440 [370-505], staged apps 550 [335-780], UpdateBrain 210, Health 140, NanoTimeKit 42, Assistant 25, liste B
903 [764-1042], PingFang 95, emoji 165, `.symbols` 818 [690-925] (transitoire). Budget single-boot = **14,90 Gio**
(§1.1). Le **pic transitoire** d'une ré-install vanilla (flow 16 recopié) ≈ **12,6 Gio < 14,90 ✓ tient sans
skip-list** ; avec la coupe LinguisticData au déploiement ≈ 11,7 Gio.

### 4.2 Dual-boot vs single-boot : le tableau de décision

| | **Dual-boot (10,36 Gio)** — plan du rapport storage | **Single-boot (14,90 Gio)** — ce dossier |
|---|---|---|
| System18 max-stock possible | 11,56 Gio vanilla → **débordement certain** (−1,2 Gio) | **11,56 Gio vanilla tient** → reste 3,34 Gio pour Data18+marge |
| Coupes INDISPENSABLES install-time | `.symbols` + skip-list obligatoire (sinon ENOSPC mi-install, pic 12,6 > 10,36) : LinguisticData + RequiredByOs + staged + UpdateBrain + Health/NanoTimeKit/Assistant + liste B (§3.6 storage) = cœur 2,1 Gio minimum, plan max 3,25 Gio pour respirer | **`.symbols` seul** (le flow le fait déjà) + LinguisticData recommandé (garde-fou pire cas) |
| Marge centrale (après Data18 1,81) | 0,00-0,46 Gio — **≥1 Gio inatteignable** (rapport storage §3.5 : « mathématiquement inatteignable ») | **vanilla : 1,52 Gio ; vanilla+LinguisticData : 2,19 Gio** |
| Marge pire cas (System haut + Data haut) | négative | vanilla : 0,62 Gio ; **vanilla+LinguisticData : 1,19 Gio ✓ ≥ 1 Gio dans TOUTES les bornes** |
| Contrainte « ≥ 1 Gio de marge » du propriétaire | **NON atteinte** (il fallait couper l'emoji/SFSymbols ou sacrifier le critère) | **ATTEINTE sans sacrifier l'UX** |

### 4.3 Quelles coupes deviennent INUTILES en single-boot (et lesquelles gardent un sens)

| Coupe (18, [H]) | Était-elle nécessaire en dual ? | Single-boot | Raison |
|---|---|---|---|
| `.symbols` dyld (0,80 Gio) | oui (transitoire > budget) | **garder** (le flow l'efface déjà — dsc_deploy, mécanisme prouvé [E]) | zéro risque runtime, dyld ne le charge pas |
| LinguisticData hors en/fr (0,67) | indispensable | **recommandée** (seule coupe discrétionnaire) | prouvée sûre depuis des dizaines de rounds ([E] 14.md:66) ; porte la marge pire cas au-dessus de 1 Gio ; en/fr intacts |
| RequiredByOs 100 % (0,43) | oui (avec ses daemons) | **inutile côté disque** | le budget ne l'exige plus ; la règle « coupler aux daemons clients » reste : si les daemon cuts RAM (uimem §B) sont faits, la coupe fichier redevient cohérente en PAIR, sinon garder les deux = comportement stock (aucun re-download : l'audit §1.1 storage a prouvé qu'un asset absent re-télécharge **si** le client tourne) |
| staged_system_apps (0,55) | oui | **inutile** — garder le stock | énumération vide sans crash attendu mais SANS précédent boot (vérif M4 à faire) ; en single-boot, garder = fonctionnalité stock (installation des apps système depuis le placeholder) |
| usr/standalone/update (0,21) | oui | inutile — garder | rien ne le lit au boot (1 hit string, §1.4 storage) ; inoffensif |
| Health/NanoTimeKit/Assistant (0,21) | oui | inutile — garder | features mortes-voulues mais inoffensives en place |
| Liste B 11 frameworks (0,88) | nécessaire à la marge | **inutile — c'est la coupe la plus risquée** (audit individuel manquant, M3) ; la supprimer de la liste = moins de chemins cassés | max stock = moins de trous de ressources |
| PingFang CJK (0,09) / AppleColorEmoji (0,16) | plan B/bas de liste | **inutiles — UX YouTube préservée** (pas de tofu CJK ni emoji) | — |
| **Daemon cuts ~45 (RAM, uimem §B)** | conditions du critère (RAM 1 Go) | **TOUJOURS requis — ce n'est pas une coupe disque** | idle 18 ≈ idle 16 +150-300 Mo + décodage logiciel YouTube ; indépendant du stockage |

### 4.4 Quel niveau de stock iPadOS 18 conserver — la recommandation

Deux mondes possibles après suppression :

- **Option A (recommandée d'abord) : garder le mix 18 installé tel quel.** Il a été installé avec les coupes
  dual-boot (skip-list). La suppression ajoute **+4,54 Gio immédiatement libres** → marge réelle
  ≈ 4,54 Gio en plus de la marge dual résiduelle (~0,2-0,5) → **~4,7-5,0 Gio de liberté** pour Data18
  (critère YouTube respire) sans retoucher un système validé. Principe : **ne pas ré-opérer ce qui boote.**
- **Option B (si ré-installation un jour) : niveau « quasi-stock »** = vanilla + `.symbols`(flow) +
  **LinguisticData hors en/fr** → System18 ≈ 10,90 Gio [10,38-11,34], marge centrale 2,19, **pire cas 1,19 ≥ 1**.
  Tout le reste (RequiredByOs, staged apps, UpdateBrain, Health, liste B, fonts CJK, emoji) **reste stock** :
  maximum de composants d'origine = zéro greffe de compensation, zéro dépendance aux hypothèses [H] de coupes,
  moins de vérifications M4. Le pic transitoire (11,7 Gio) tient dans 14,90 sans skip-list.
- Vanilla pur (11,56 Gio) : marge centrale 1,52 ✓ mais **pire cas 0,62 < 1** — acceptable seulement si le
  propriétaire accepte que la contrainte ≥1 Gio soit « centrale, pas garantie ». La coupe LinguisticData
  (seule) achève de garantir la contrainte pour ~0,67 Gio de texte non en/fr.

**Conséquence s2 à documenter (demandée)** : la suppression de s2 emporte le systembag/Data des 12 →
**rien pour le 18** (son systembag vit dans sa propre Data, contre le BAG1 device-global intact, §1.5),
mais le **rollback devient uniquement restauration Finder complète** — il n'existe plus de chemin
« boot 12 pour vérifier un truc » : toute anomalie du mix se diagnostique sur le mix (SSH/ramdisk) ou
finit en §3.2. C'est le vrai prix du single-boot, à signer avec les yeux ouverts.

---

## 5. Livrable 5 — Verdict GO/NO-GO, préconditions, ordre du jour J

### 5.1 Verdict

**GO technique pour la migration définitive**, sous les 4 conditions non négociables ci-dessous. Le boot
tethered accepté par le propriétaire supprime l'objection d'usage ; l'espace récupéré (+4,54 Gio) est la seule
voie qui satisfait la contrainte de marge ≥ 1 Gio ; le coût (perte du filet « boot 12 », rollback = restauration
complète uniquement) est documenté et assumé. **NO-GO automatique** tant que : le mix 18 n'a pas passé la
checklist matérielle, le snapshot donor n'est pas pris+vérifié+sauvegardé, ou P1-P3 ne sont pas appliqués.

### 5.2 Checklist des préconditions (à cocher avant tout geste — jamais maintenant)

**Le 18 validé matériellement — critères EXACTS** (généralisation de la checklist J3 Phase 5 au mix 18,
à exécuter sur le mix installé en dual-boot, chaque item = un GO/NO-GO) :
1. [ ] **Boot SpringBoard 18** (mix) jusqu'à l'écran d'accueil, tactile OK — dernier écran si verbose ;
2. [ ] **Wi-Fi** joint un réseau + IP ; **audio** (sonnerie) ; **GPU/Metal** (animations) — les trois déjà
   prouvés par le 16 sur ce matériel (J3), à re-tester sur 18 ;
3. [ ] **YouTube** installé depuis l'App Store et **lecture effective** (le critère mission : ≥17 exigé, le
   mix 18 l'atteint par construction de SystemVersion 18.7.12 — uimem A2) + **YouTube Music** ;
4. [ ] **Résolution mémoire tenue** : pas de jetsam-kill en boucle pendant une session YouTube (daemon cuts +
   retune SB 130 appliqués, uimem §B) — le régime serré du 18 (décodage logiciel) est le vrai risque A8 ;
5. [ ] **Data18 chiffrée montée** (preuve SEP v0 pont OK en 18) + activation/App Store fonctionnels ;
6. [ ] **Baseband/téléphonie** sous 18 (signal, appel test) — greffes Mav10+bbticket déjà validées 16 ;
7. [ ] **df System/Data à J+1** documenté (croissance Data surveillée — leçon MobileAsset du 14).

**Préconditions outillage/état** :
8. [ ] `slots snapshot` exécuté (s1 vivant) ; `slots verify` PROPRE (sha256) ; snapshot **copié hors repo**
   (state/ gitignoré) + `state/n61/volumes.json`, `IM4M.bin`, `llb/<ECID>/llb.img4` sauvegardés (2 exemplaires) ;
9. [ ] Patchs **P1-P3** appliqués sur la branche + testés (dry-run + simulation slice absent) ;
10. [ ] Outil `outils/singleboot_deletefs.py` écrit avec gates (§5.3) et relu (S22 : valeurs exactes vs
    attendues AVANT toute écriture — le standard de la Phase 2) ;
11. [ ] IPSW 12.5.8 : présent (`repos/refract/ipsw/`, 3,03 Go) **et** toujours signé vérifié sur ipsw.me
    (précondition de §3.2) ; Mac : disque libre ≥ ~6 Gio pour un éventuel run de reprise ;
12. [ ] Revue de ce dossier par le propriétaire = GO explicite humain (l'acte est irréversible pour le 12).

### 5.3 L'ORDRE des opérations le jour J (à ne JAMAIS exécuter maintenant)

1. **Re-vérif préconditions** (§5.2, 8-12) + `slots list` (le mix 18 installé, s1/s2/s3/s5 en place) ;
2. **Backup final** : snapshot donor + état + IM4M + LLB → 2e copie hors repo ;
3. **(Option recommandée) `refract.py llb dfu`** : power-on → DFU direct — en single-boot c'est l'état de vie
   normal (power-on seul ne boote plus rien) ; le backup LLB dans `state/` permet le retour arrière
   (`llb restore`) tant que le matériel répond ;
4. **DFU #1 → ramdisk** (`refract.py ramdisk`) ; **SEP vivant** (`seputil --ping` — chargé une dernière fois
   depuis s1 par `ensure_sep`, sa dernière utilisation) ;
5. **Table AVANT + gates** (l'outil, standard Phase 2) : s1 = `System` 4,04 Gio non chiffrée ; s2 = `Data`
   512 MiB chiffrée ; s5 = `DataB` 20 KiB chiffrée ; s3 = `Baseband Data` **présent et non touché** ;
   le slot du mix 18 = System/Data du 18 avec ses noms exacts ; **toute anomalie → ABORT, rien écrit** ;
6. **Suppressions dans l'ordre** (chacune : umount de tous ses points, `apfs_deletefs`, « Successfully deleted »,
   revérif hors conteneur, table APRÈS) : **s5** (SEP vivant requis) → **s1** → **s2** (SEP vivant revérifié
   avant) — s1/s2 sont le point de non-retour final et se font en dernier bloc logique ;
7. **Bookkeeping** : `slots identify` (exerce P1+P2+P3 en réel — le test de survie du pipeline sans s1) +
   `content` s1/s2/s5 → rien (nettoyage d'état documenté) ;
8. **DFU #2 → boot du mix 18** (`refract.py boot --system 18-x`) : **le test d'acceptation du single-boot** —
   le téléphone doit booter tethered depuis un conteneur sans iOS 12 ;
9. **df + critère YouTube** re-validé (§5.2.1-4) sur le nouvel espace libre ;
10. **Décision Option A/§4.4** : ne rien retoucher (recommandé) — une éventuelle ré-install quasi-stock
    (Option B) est un jour-J2 distinct, avec son propre runbook et ses propres gates.

### 5.4 Ce qui reste vrai après le jour J (à relire avant chaque geste futur)

- s3 et la zone baseband : **intouchables pour toujours** (§1.3, §3.5) ;
- le snapshot donor (Mac, sauvegardé) = la seule source de natifs : toute perte = ré-install amoindrie
  (baseband mort) jusqu'à restauration Finder → le garder avec les backups de `state/` ;
- toute restauration Finder future change l'APTicket → `extract-im4m` + régénération auto du snapshot
  (s1 revit) → le ladder complet reste rejouable indéfiniment ;
- le téléphone sans Mac ne boote pas seul (tethered) : c'est le mode de vie accepté.

---

## Sources (code et mesures)

- **Mesures** : `notes/j3-install.log:4520-4526` (table volumes 14,90 GiB / s1 4,04 / s2 512,15 / s3 788 KiB /
  s5 20 KiB), `:4851-4863` (System16 8,10 GiB / Data16 623,11 MiB, rôles), `:4493-4497` (Phase 2, SEP depuis s1,
  apfs_deletefs s4/s6 « Successfully deleted »), `:4835+` (systembag /mnt7 keybags), fin de log (J3 BOOT RÉUSSI,
  checklist Phase 5) ; `notes/j2-install.log:1441` ; `repos/refract/docs/n56/14.md:66` (conteneur 3 906 239 blocs).
- **Code** (branche `j3-n61-ios16` @ 9b6fbe8) : `core/context.py:262-284` (verify_device_system + branche
  snapshot), `core/installation.py:56-66`, `core/overlay.py:96-106`, `core/ramdisk.py:32,282,388-417,419-447,
  449-476` (SEP_FIRMWARE, systembag iOS 12 ramdisk, _build_sep_firmware, ensure_sep, _load_sep_from),
  `core/donors.py:117-147,205-243` (snapshot_device, PERSONALIZED, refresh_if_stale), `core/flow.py:101-129,
  130-152` (_need_ramdisk/_refresh_donor, _slot_prepare_volumes), `core/slots.py:19-27,157,196-204,209-218,
  294-302,345-377` (protection/check_format/record_identification), `core/slots_cli.py:33,93-107,257-337`
  (SOURCE_BUILD, _device_flow, cmd_format/identify/delete), `refract.py:201-218` (system_binding),
  `core/slots_device.py:45-120,135` (ensure_slot_volumes, wipe_slice, delete_slice), `core/volume_identify.py:45-72`,
  `core/boot12.py` (boot 12 = rd=disk0s1s1), `core/llb.py` (LLB ASP, dfu/restore, backup ticket, RAM-disk :60-67),
  `core/native_device.py:31-38`, `devices/n61.py` (slices, native 16H88), `patches/n61/donor_whitelist.py:8-26`,
  `patches/n56/shared/impl/rootfs/baseband_firmware.py:4-26,59,85`, `patches/n56/ios16/impl/rootfs/common.py:86-95`,
  `docs/volumes.md` (règles partitions/donor), `docs/n56/13.md` (SEP fallback IPSW prouvé实机, BAG1, keybags).
- **Rapports projet** : `mix18/storage/RAPPORT-STORAGE.md` (modèle System18 11,56 [10,96-12,13], coupes [H],
  budget 10,36, §3.5 marge ≥1 Gio inatteignable en dual), `mix18/compat/RAPPORT-COMPAT.md` §8,
  `mix18/uimem/RAPPORT-UIMEM.md` (daemon cuts RAM), `mix18/m0/RAPPORT-M0.md` (tailles dmg 18),
  `rapports/hote-gonogo.md` §2-3 (checkm8/gaster RAM-only, preuves code), `rapports/j3-pr24-review.md:36`
  (Tunings hors whitelist), `notes/J3-runbook.md`, `notes/J3-jourJ-procedure.md`, `notes/J2-runbook.md:39,83`
  (restauration signée / conteneur propre), `notes/zips-retires-manifest.md` (re-téléchargements),
  `outils/phase2_deletefs.py` (précédent deletefs + gates), `outils/s5-surgery.py` (histoire s5/BAG1).
- **Web (pour s3 et la signature)** : Apple File System Reference (rôle de volume « Baseband » = données
  mutables utilisées par le firmware radio) ; ipsw.io (politique de signature : seule la dernière version
  reste signée → 12.5.8 terminal = restauration toujours disponible) ; mécanisme `restored` (crée les
  conteneurs APFS, streame le rootfs, flash baseband+SEP, installe le ticket).
