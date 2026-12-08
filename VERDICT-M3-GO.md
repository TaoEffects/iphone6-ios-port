# VERDICT M3 — Consolidation des 7 investigations : GO pour l'intégration iOS 18 sur iPhone 6 (n61)

8 déc 2026 (après-midi). Synthèse décisionnelle consolidant M0, M1, M2, COMPAT, PACSCAN, STORAGE, UIMEM, SINGLEBOOT.
Chaque axe est sourcé par son rapport (liens en tête de section). Les validations statiques ne comptent
pas comme preuve matérielle : le GO conditionne l'install au boot réel — c'est le principe.

## La question

Peut-on intégrer le mix iOS 18 (kernel tvOS 18.6 22M84 + userspace iPadOS 18.7.12 22H390, donor iPad 7)
dans le pipeline refract, compiler le boot pack hors matériel, puis l'installer sur l'iPhone 6 ?

## Le tableau des axes

| Axe | Rapport | Verdict | Preuve maîtresse |
|---|---|---|---|
| Chiffrement AEA (pipeline) | [M0](m0/RAPPORT-M0.md) | **CASSÉ** | Clés HPKE dans le prologue + PEM public Apple ; RecoveryOS tvOS 18.6 déchiffré + monté en preuve réelle ; streaming prouvé par PACSCAN (aea_stream.py, octet-par-octet contre /usr/bin/aea) |
| Contrats kernel (SEP/SKS/LSE/sandbox/DT) | [M1](RAPPORT-M1.md) | **PRÊT** | 123 checks byte-exact ; SKS 11/11, SEP 27/27, LSE 16/16, sandbox ×2, dt_xnu24 17/17 |
| Kernel patché (M2) | [M2](RAPPORT-M2.md) | **PRÊT** | build18.py → kernel 0x2984000 + kc.full.lzss 21,4 Mo ; verify18 **101/101** (rejoués indépendamment par l'orchestrateur) ; 4329 octets modifiés, tous dans les 30 fenêtres déclarées |
| Mur PAC (userspace) | [PACSCAN](pacscan/RAPPORT-PACSCAN.md) | **TOMBÉ pour 18.7.12 arm64** | 3793 dylibs / 710 791 991 instructions = **0 TRAP atteignable** ; launchd 0 PAC ; rootfs 2856 binaires 0 TRAP ; comparaison : 17.7 arm64e = 25,9M PAC (le mur existe) vs 18.7.12 arm64 = 0 |
| Compat runtime kernel↔userspace | [COMPAT](compat/RAPPORT-COMPAT.md) | **GO-CONDITIONNEL** | XNU-11417.140.69 pairing exact ; TC Apple claires v2 24 o (trst 2830/trcs 89/trca 30) ; top-3 risques avec signatures de panne |
| Stockage (dual-boot, iOS 12 gardé) | [STORAGE](storage/RAPPORT-STORAGE.md) | **TENABLE, serré** | System18 vanilla ≈ 11,56 Gio NE TIENT PAS → coupes install-time ~3,2 Gio → System18 ≈ 8,4-8,6 Gio, **marge 0,0-0,5 Gio** (la demande ≥1 Gio est inatteignable en dual-boot ; atteignable en single-boot post-validation) |
| Mémoire 1 Go | [UIMEM](uimem/RAPPORT-UIMEM.md) | **CONFIG PRÊTE** | Pas de swap sur A8 → le retune EST la mémoire ; compose J171 + watermark 77 + SB 150→130 + WebContent 840/840, install-time ; YouTube 480p marge correcte, 720p zone grise |
| UI iPad sur 750×1334 | [UIMEM](uimem/RAPPORT-UIMEM.md) | **VIVABLE** | Idiom phone porté par le DT natif n61 (mesuré) ; précédent J2 = ce cas exact ; YouTube/YTM universels → slice iPhone 375 pt |
| Migration single-boot (post-validation) | [SINGLEBOOT](singleboot/RAPPORT-SINGLEBOOT.md) | **GO technique conditionnel** | +4,54 Gio (jamais s3 baseband) ; 3 patches pipeline ~28 lignes ; système quasi-stock avec marge ≥1 Gio dans toutes les bornes ; snapshot donor = précondition critique |

## Le verdict : **GO pour M3**

Aucun mur ne subsiste sur le chemin de l'intégration. Les trois murs historiques du verdict de novembre
sont tombés un par un, chacun avec des preuves mesurées :

1. **« Tout iOS 17+ est arm64e-PAC »** → FAUX pour 18.7.12 : la ligne A10 (dernière arm64) existe en
   18.7.12 avec un dyld cache 100 % arm64, 0 instruction PAC-TRAP sur 710,8 millions scannées.
2. **« Le kernel 18 pour A8 n'existe pas »** → tvOS 18.6 (Apple TV HD, A8) le fournit, et il est
   maintenant patché pour n61 (SEP split-init, SKS ABI 16.6 v0, LSE EL0, sandbox graft), 101/101.
3. **« Les dmg 18 sont indéchiffrables »** → la clé est dans le fichier, le déwrapper est public.

## Les conditions du GO (à respecter pendant M3)

1. **Marge stockage** : en dual-boot, la marge sera **0,0-0,5 Gio** après les coupes install-time
   (~3,2 Gio : .symbols, LinguisticData hors en/fr, staged apps, RequiredByOs AVEC ses daemons,
   update, Health/Assistant, PingFang). C'est en dessous de la demande initiale ≥1 Gio — le
   propriétaire l'a acceptée comme monde transitoire : la validation se fait en dual-boot serré,
   la marge ≥1 Gio redevient atteignable en single-boot après validation (marge 1,19-2,19 Gio,
   système quasi-stock). Les coupes RequiredByOs/daemons vont ENSEMBLE (sinon re-téléchargement
   MobileAsset — le scénario du port 14).
2. **Risque n°1 au boot : le wait SEP asynchrone** (flux 0x6600db0, hooks wake dormants) —
   signature de panne documentée, à qualifier au premier boot.
3. **Les TC v2** : charger les 3 TC Apple (trst/trcs/trca) + étendre trustcache.py v1→v2 + insérer
   les cdhash re-signés — erreur ici = launchd tué en boucle (boot mort, récupérable par DFU).
4. **WLAN** : wifid 18.7.12 face à notre kext j42d — prouvé à l'échelle 16, repli DEXT documenté.
5. **AGX** : greffer les bundles tvOS 18.6 (AEA, clés M0) contre le framework 18.7.12 ; repli = le
   duo AGX 16.6 transplanté (qui marche aujourd'hui sur le 16).
6. **Interdits inchangés** : jamais s3 (baseband), jamais le firmware SEP/baseband physique, jamais
   iOS 16 supprimé sans GO explicite ; le téléphone ne bouge pas avant validation complète hors
   matériel du boot pack M3.

## Ce qui reste faux tant que le téléphone n'a pas booté

Tout ce qui précède est statique/mesuré/byte-exact. Le premier boot réel dira : le wait SEP async,
la TC v2 chargée par le kernel patché, wifid face au kext, le compose jetsam install-time, l'idiom
phone rendu par le DT. C'est le plan de test M4 — chaque risque a sa signature de panne documentée.

## Décision d'exécution

M3 phase A (autonome, hors téléphone) : intégration dans refract (target ios18, strip_tv peeling
physique, TC v2, greffes §9 compat, jetsam install-time, skip-list de coupes au stream, DT dt_xnu24)
→ **boot pack iOS 18 compilé et vérifié hors matériel**.
M3 phase B (avec le propriétaire) : install sur le téléphone — un GO explicite sera demandé avant
toute écriture NAND, combo DFU requis, iOS 12 en secours, iOS 16 intact.
