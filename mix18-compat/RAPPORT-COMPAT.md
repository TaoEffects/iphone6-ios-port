# RAPPORT-COMPAT — audit de compatibilité RUNTIME : kernel tvOS 18.6 (22M84, j42d, A8) ↔ userspace iPadOS 18.7.12 (22H390, iPad7/A10)

**Mission mix18-COMPAT.** Le chaînon manquant entre M1 (contrats kernel byte-exact, statique) et le premier boot
(M4) : ce que les vérifications statiques ne prouvent pas. Tout ce qui suit sépare explicitement
**[S]** = prouvé statiquement (mesure locale, reproductible, commande/offset fourni), **[E]** = prouvé
empiriquement par le port 16 qui tourne aujourd'hui sur le n61 (j3-install.log), **[H]** = hypothèse à
tester au boot, **[M0]** = bloqué sur la livraison du déchiffrement AEA.

Faits de base vérifiés moi-même avant de bâtir (héritage contrôlé) :
- `strings kernel.22M84.j42d.raw` → `xnu-11417.140.69~6/RELEASE_ARM64_T7000` ; `kernel.22H390.ipad7c.raw`
  → `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8010`. **Même XNU-11417.140.69** — le claim central du
  mix est exact [S]. Le tag `xnu-11417.140.69` existe publié chez apple-oss-distributions (GitHub, requête du jour).
- Kexts parsés (`_PrelinkInfoDictionary`, `tools/prelink_info.py`) : j42d 22M84 = **164** bundle-ids,
  ipad7c 22H390 = **227**, j42d 16.6 = 161. Cohérent avec M1 (164 uniques) [S].
- 0 PAC sur les 3 kernels : déjà prouvé (frankenios §1.2, scan_pac) — non re-scanné ici, la méthode est
  validée 1:1 (preuves-pac §1.2) [S, héritage vérifié].
- M0 n'est plus un mur théorique : `m0/logs/proof_*.json` montrent les clés FCS en main
  (`fcs_key_ipad_22H390.pem`), HMACs root-header/cluster vérifiés, segment 0 de chaque volume déchiffré.
  Les tailles décompressées ci-dessous viennent de ces proofs [S].

---

## 1. Axe 1 — PAC/dyld : le dyld cache 18 et le kernel 22M84 se parlent comment ?

**Ce qu'on sait [S].** Le kernel 22M84 contient le **dyld pager complet** — le composant kernel qui
s'occupe du cache : `dyld_pager_data_request` @0x475ed, `shared_region_map_and_slide_2_np` @0x435ce
(l'appel Mach que dyld utilise pour mapper le cache avec slide-info), `task_register_dyld_shared_cache_image_info`
@0xe461f0, gestion des chained fixups « chain32 » et « out of range bind ordinal » (strings autour de
0x475ed). Le kernel n'exécute pas dyld (dyld vit dans le cryptex SystemOS, côté userspace) mais il
**valide et slide les pages du cache** : c'est une vraie ABI kernel↔userspace, la seule du dossier dyld.

- Les mêmes strings dyld-pager existent à l'identique dans ipad7c 22H390 (@0x46806, @0x427d5…). Le cache
  18.7.12 a été construit POUR xnu-11417.140.69(.706.66) par Apple ; notre kernel est xnu-11417.140.69~6.
  **Le pager qui lira le cache est le même code, même ligne, deux respins** [S].
- Boot-args : `amfi_get_out_of_my_way` **absent des 3 kernels** (16.6 compris, qui boote) — le port n'en
  a jamais eu besoin ; `cs_enforcement_disable` @0xaddd80 (j42d) présent comme en 16.6, mécanisme AMFI
  identique (`amfi interface is stale` @0x7dcbb). Le kernel ne parse **aucune** variable dyld env — les
  `DYLD_*` sont traitées par dyld (userspace) et désactivées en release ; rien à faire côté kernel [S].

**Ce que le port 16 a prouvé [E].** `rootfs/dyld_cache.py` + `impl/rootfs/dsc_deploy.py` : le port
reprend le cache Apple **tel quel** (subcaches `dyld_shared_cache_arm64*`), le re-signe **page 4K**
ad-hoc (l'A8 ne valide que des 4K), y écrit les patchs en place (telephony/avgestalt/gpu_compat/motion),
supprime `.symbols`, et l'insère au boot via TC. Preuve : SpringBoard tourne aujourd'hui avec ce flow.
Les « closures » ne sont pas reconstruites par le port : elles viennent avec le cache du donor (les
patchs sont in-place, les closures restent valides). **Le format closure n'est donc pas un point de
friction du mix** — contrairement au slide-info, qui traverse le kernel.

**Risques runtime concrets.**
1. **Slide-info/chained-fixups du cache 18.7.12 vs pager 22M84** [H, faible] : même ligne XNU des deux
   côtés ; le seul écart possible est un delta entre les respins ~6 et .706.66 dans `vm_shared_region`
   (probabilité négligeable, le pager est stable des années). Se signature de panne : panic très
   précoce `dyld pager slide error` (@0x475ed) au premier mmap — diagnostic série immédiat.
2. **Re-sign 4K du cache 18** [H] : `dsc_resign.py` doit re-valider le format d'en-tête signature du
   cache 18 (auto-descriptif SuperBlob 0xfade0cc0 — mécanisme identique prévu ; à re-vérifier sur le
   vrai fichier).
3. **Le module KPF palera1n « dyld »** (injection tweaks, rootless_bootstrap) est matché sur la version
   dyld 16.7.16 — à re-dériver pour dyld 18.7 [M0].

**Comment vérifier dès que M0 livre la clé** (checklist dyld, 20 min) :
1. `file …/dyld_shared_cache_arm64` → slice **arm64**, pas arm64e (attendu : l'iPad 7 n'a pas de PAC
   matériel — corroboration : kernel 22H390 arm64 ALL 0 PAC [S], binaires fat du train 22H390 arm64
   0 PAC (frankenios §2.3) [S,héritage], AppOS 22H390 analysé ce jour [S]).
2. `outils/scan_pac.py` sur le cache → **0 PAC attendu** (c'est LA vérification que preuves-pac §2
   n'a pas pu faire sur 18 — le mur AEA).
3. Header du cache : lire le champ version slide-info (offset `slideInfoOffset` de l'en-tête) et
   vérifier qu'il est dans les versions que `vm_shared_region` de 22M84 décode (comparer le header
   au code du pager ; la 16.7.16 D21 qui marche est le contrôle positif).
4. Confrontation positives : le cache 16.7.16 D21 (local, monté dans
   `repos/refract/ipsw/cache/derived/ios16-20H392/mnt/cryptex_os/`) doit passer les mêmes checks —
   calibration 1:1 comme pour preuves-pac §1.2.

**Bloqué-M0** : tout ce qui touche au contenu du cache (closures réelles, slide-info réel, taille des
subcaches, `.symbols` 18, palera1n dyld module).

---

## 2. Axe 2 — SEP/CoreCrypto : ce que le userspace 18.7.12 appelle

**Ce qu'on sait côté kernel [S, M1].** Table RPC SKS **82 entrées** @0x6eb4188 (73 en 16.6), ABI v0 des
callers préservée 7/8, encodeurs localisés, +op 32. Les corps v0 manquants viennent du donor 19H422
(méthode `sks_rpc.py::donor_map`, [E] — ça boote sur le 16).

**Ce qu'on sait côté userspace [S, mesure du jour].** J'ai tiré et analysé le **seul userspace 22H390
accessible sans AEA** : le volume `Cryptex1,AppOS` (`094-32850-046.dmg`, 16 777 216 o, **clair** —
tiré par range, 12 Mo réseau, sha256 32787fed…). Contenu : la stack Safari/web (webpushd, Safari.History,
BookmarksSyncAgent, PasswordBreachNotifications, CacheDelete — 31 bundle-ids com.apple.* visibles).
Résultat négatif net : **0 référence** à CoreCrypto/`AppleSEPKeyStore`/`aks_system_key_operation`/SecKey
dans tout le volume ; les hits « SKS »/« cck » sont du bruit binaire. Conclusion : **la surface SKS
userspace vit dans le cryptex SystemOS** (keybagd, securityd, CoreCrypto dans le dyld cache) →
**l'audit userspace SEP est bloqué-M0**. Note : ce volume a un en-tête propriétaire de 32 octets avant
le NXSB APFS (0x8ab4b666…) — `hdiutil` le refuse, lecture par strings/raw seulement ; à documenter pour
M3 (le déploiement AppOS est nécessaire, il porte des daemons du train 22H390).

**Ce que le userspace appellera (raisonnement, [S] sur la structure).** Les frameworks 18.7.12 parlent
au kernel via `AppleSEPKeyStoreUserClient` (IOKit) → sélecteurs RPC 1..82. Le kernel patché M2 expose :
sites modernes hookés (redirigés vers le pont v0 vers le SEP iOS 12.5.8) + corps v0 natifs + table 82.
Le seul vrai delta vs 16 : la table a +9 entrées et le backup bump 31→32 (M1 §1.2). **Si un daemon du
premier boot (keybagd 18) utilise un op qui n'était pas dans la table 73, il frappera un dispatch
inchangé — soit refus propre, soit format inattendu.** Les formats de requête exacts de 22M84 restent
la seule inconnue non prouvable statiquement (M1 la documente comme TODO M2).

**La prédiction empirique [E→H].** Sur 16 : Touch ID **MORT** (sepOS physique 12.5.8 vs ABI Mesa 16.6 ;
j3-install.log:5013) mais **keybag OK** (MKBKeyBagCreateSystem, j3-install.log:4869) et **activation
Apple PASSÉE** (patch UIK). Le mur est dans le SEP firmware, pas dans le kernel ni le userspace →
pour 18 : mêmes shims, même résultat attendu — **Touch ID mort, activation franchissable, keybag OK**.
La greffe `AppleMesaSEPDriver` (présent DANS le kernel ipad7c local, 26 strings — greffable directement
depuis le kernel du donor, plus proche que le 16 qui la prenait des kernels iPhone) est à faire pour
que biometricd ne crash pas, pas pour ressusciter Touch ID.

**Fauxserait** : un op 78-82 utilisé par keybagd au premier boot avec un format v4+ non couvert par le
contrat M1 → blocage du boot en mode « erreur SEP » (visible en série, cf. 16.md e007c00d). Validation :
premier boot RAM-only + logs série ; le contrat M2/M3 doit vérifier les dispatch des 9 nouveaux
entrées (sélecteur → handler null ?).

---

## 3. Axe 3 — IOKit user clients : carte userspace ↔ kernel + greffes M3

**Méthode [S].** Le kernel **ipad7c** est le jumeau du userspace 18.7.12 : ce qu'il contient = ce
qu'Apple fournit à côté de CE userspace. Tout ce qui manque au j42d 22M84 (notre kernel) est un
candidat greffe. Différentiel mesuré (parse des 3 prelink + strings UserClient, `work/iokit_map.json`) :
- **95 kexts ipad7c sans j42d**, **32 j42d sans ipad7c**.
- L'essentiel des 95 : silicium A10 (T8010IO/PMGR/PCIe/CLPC/SmartIO/SOCTuner, PMU D2365, AGXG9P,
  AVE2, H9CamIn, baseband PCI D101, SPU, audio CS42L83/CS46L10…) → **inutiles sur n61** (hardware
  différent, DT n61 ne matche pas). Le kernel j42d a ses propres drivers A8 : AppleT7000*, AppleD2186PMU,
  AGXG4P v30.4, AppleAVEH7, AppleVXD393, AppleMultitouchSPI, AppleBCMWLANCore, AppleHSICEthernet, AE2 [S].
- **59 classes ipad7c sans j42d** ; les user clients manquants au j42d qui intéressent le n61 :
  `AppleBiometricServicesUserClient`, `AppleMesaUserClient`, `IOBiometricUserClient` (Touch ID),
  `AppleH9CamInUserClient` (caméra), `AppleStockholmControlUserClient`, `AppleIPAppenderUserClient`,
  `AppleSPU*UserClient` (capteurs A10), `AppleLMBacklight` (rétroéclairage), `AppleALSColorSensor`,
  `AppleEmbeddedGPSControlUserClient`, `AppleHDQGasGaugeControlUserClient` (jauge batterie), `AppleHIDTransport*`
  (clavier HID), `AppleBasebandUserClient`/`ConvergedIPCBB` (cellulaire) [S].

**La découverte du jour — WLAN** [S] : le kernel ipad7c **n'a PAS le kext WLAN** (0 bundle-id BCMWLAN dans
son prelink) ; son Wi-Fi est un **DEXT DriverKit** : strings « AppleBCMWLAN Dext didn't respawn within
%u milliseconds » @ipad7c:0xf8b909, « AppleBCMWLANBusInterfacePCIe Dext crashed » + le chargeur
`/usr/libexec/wifiFileLoader`/`ACIWiFiUserClientFileLoader` à côté d'`AppleBCMWLANCore` @0x120f9fb.
Le j42d 22M84 a AUSSI les strings DEXT (@0xb56d7a) **et** le kext kernel complet `AppleBCMWLANCore`
(@0xbc23a8, bundle-id présent, 69 strings) — runtime DriverKit identique dans les deux kernels
(`IOUserServer` ×38 dans les deux, `dext` ~70 dans les deux).
- **Risque concret [H]** : wifid 18.7.12 (userspace donor) est compilé pour un monde DEXT. Deux chemins :
  (a) kext kernel j42d + `wlan_4345` (le chemin prouvé 16 : Wi-Fi fonctionne aujourd'hui avec wifid
  16.7.12 sur le même kext — et le wifid du train 18.6 tvOS parle AUSSI au kext kernel puisque
  l'Apple TV HD fonctionne) ; (b) DEXT du donor (binaire dans le cryptex SystemOS, [M0]) contre le
  runtime DriverKit de j42d.
- **Fauxserait (a)** : que wifid 18.7.12 ait droppé le chemin IO80211 kernel (les strings kernel ipad7c
  montrent les DEUX interfaces : `AppleBCMWLANIO80211APSTAInterface` ET `AppleBCMWLANSkywalkInterface`
  — la famille garde les deux) [S]. Plan : essayer (a) au premier boot, (b) en repli documenté.

**Greffes M3 (table complète §9).** Le pattern est celui du 16 : `port_*` depuis les kernels iPhone
15.8.8/16.7.16 locaux (méthode transplant + profils ABI JSON, [E]). Nouveautés vs 16 à traiter :
`AppleLockdownMode` (18, opt-in, probablement inertifiable), l'absence `IOGPUFamily` (ipad7c l'a,
j42d a `IOAcceleratorFamily2`/`IOAccelMemoryInfoUserClient` — les métriques GPU userspace 18 qui
cherchent `IOGPU*` dégraderont, pas bloquant).

---

## 4. Axe 4 — GPU/AGX : le couple kernel/userspace

**Ce qu'on sait [S].** j42d 22M84 : `AGXG4P` v30.4 (bundle présent, personality `AGXAcceleratorG4P_B0`,
IONameMatch `gpu,t7000` — DT n61 ✓, M1 §1.3/frankenios §1.3) ; user client **`AGXSharedUserClient`**
@0xd2e053. ipad7c : `AGXG9P` + `AGXDeviceUserClient` @0xcd9a5e + **IOGPUFamily** — l'iPad 7 (A10 = G9P,
GT7600) n'utilise PAS le même driver GPU que l'A8 (G4P, GX6450).

**Conséquence directe** : la stack Metal userspace de l'iPad 18.7.12 (`AGXMetalA10`-class, dans le
cryptex [M0]) ne pilotera PAS notre AGXG4P. Il faut greffer **AGXMetalA8 + AGXGLDriver de tvOS 18.6**
(volume `043-17633-092.dmg.aea`, 7 593 787 392 o décompressés mesurés par M0 — l'extraction utile est
de quelques dizaines de Mo) → **dépendance M0**.

**Pourquoi c'est le chemin le moins risqué [E+S]** :
- Le pairing kernel AGXG4P 30.4 + AGXMetalA8 18.6 est **prouvé par Apple lui-même** : l'Apple TV HD
  (A8, même kernel 22M84 exact) rend toute son UI en Metal sous tvOS 18.6.
- Le pairing framework iOS + driver tvOS A8 est **prouvé par le port 16** : userspace D21 16.7.16
  (A11 !) + AGXMetalA8 tvOS 16.6 → Metal OK sur le téléphone (j3-install.log:5011 « animations
  fluides = Metal/agx confirmé »). En 18 : framework Metal 18.7.12 (construit pour G9P — même famille
  AGX legacy que G4P) + AGXMetalA8 18.6. Le seul delta est 18.6→18.7 du driver vs framework — plus
  petit que le saut A11→A8 déjà franchi au 16 [H, risque moyen-faible].
- Repli si le framework 18.7 refuse le bundle 18.6 : greffer le duo AGXG4P+AGXFirmwareKext **16.6**
  dans le kernel 18.6 (machinerie transplant, frankenios §8.2) — documenté, à ne tenter qu'en secours.

**Fauxserait** : SpringBoard boote mais écran noir/verrouillé sur le rendu (backboardd OK, rendu
AGX KO) → signature claire en série, bascule repli 16.6.

---

## 5. Axe 5 — Services essentiels : launchd, XPC, AMFI, **trust caches**

**La trouvaille du jour [S] — le format des trust caches 18.** iOS 18 ne livre plus de
`TrustCache.*.im4p` en all_flash ; il livre des **TC par volume**, en clair dans l'IPSW (tirés par
range, 71 Ko total) :
| membre | type IM4P | payload | version | entrées | taille/entrée |
|---|---|---|---|---|---|
| `Firmware/094-32804-046.dmg.aea.trustcache` (rootfs) | `trst` | 67 944 o | **2** | **2 830** | **24 o** |
| `Firmware/094-33089-046.dmg.aea.trustcache` (SystemOS) | `trcs` | 2 160 o | **2** | 89 | 24 o |
| `Firmware/094-32850-046.dmg.trustcache` (AppOS) | `trca` | 744 o | **2** | 30 | 24 o |

Contrôle croisé : les TC par volume de l'IPSW **16.7.16 D21** (local, dézippé du fichier présent)
sont **AUSSI version 2, 24 o/entrée** (rootfs 087-86694-044 : 66 120 o, 2 754 entrées ; SystemOS
087-86588-047 : 61 entrées). Le format TC v2 (cdhash20 + hash_type + flags + constraint) est donc
**stable sur toute la fenêtre kernel du mix** (xnu-8796 → xnu-11417). Le kernel qui accepte la TC v2
d'aujourd'hui est celui de 16.6 — qui boote le port [E] — et 22M84 partage les strings TC
**byte-identiques** avec ipad7c (« unexpected size for TrustCache property » j42d@0x7de2c /
ipad7c@0x7d885, `loadTrustCache` @0xad981d/@0xb5ae1d, « amfi interface is stale » @0x7dcbb — le
panic kern_trustcache.c:135 exige amfi TrustCache.version ≥ 2, source xnu-11417.140.69 publiée) [S].

**Conséquences pratiques pour M3** :
1. **Le userspace 18.7.12 stock est couvert par les TC d'Apple** : les cdhash des binaires d'origine
   sont dans les 3 TC v2 (trst/trcs/trca), en clair dans l'IPSW. M3 doit les **charger** (mécanisme
   du port : TC statique boot + TC loadables) — pas les re-dériver. Seuls les fichiers RE-SIGNÉS par
   le port (dyld cache re-signé 4K, launchd cache, overlays, daemons bootstrap) exigent l'insertion de
   leurs nouveaux cdhash [S+M1].
2. **`core/trustcache.py` doit être étendu v1→v2** : le port construit aujourd'hui des TC v1
   (22 o/entrée, `trustcache.py:70-72`) ; il faut émettre 24 o avec le champ constraint (et/ou
   vérifier que le kernel 22M84 accepte encore les TC v1 statiques — l'acceptation v2 est prouvée,
   la v1 reste à confirmer sur 11417 avant de choisir) [S + petite vérif M3].
3. **Page 4K** : la validation des signatures reste 4K (A8) — le resign `dsc_resign.py` inchangé en
   principe, à re-valider sur le cache 18 [M0].

**launchd/XPC [E+S]** : launchd 18.7.12 vient du cryptex [M0] ; kernel 22M84 = même XNU que le kernel
natif de ce userspace → les invariants spawn/jetsam/memorystatus (strings `jetsam` ×47 en 22M84,
identiques en nature au 16.6 ×41 qui boote) sont couverts par le pairing Apple lui-même [S].
`launchd_cache.py` (le cache `System/Library/xpc/launchd.plist` re-signé ad-hoc détaché 4K) doit être
re-exécuté contre la plist 18.7.12 [M0 → M3]. Le piège lsd du 16 (entitlement
`com.apple.security.iokit-user-client-class` pour `AppleMobileFileIntegrityUserClient`, sinon 417
appex ignorés — `impl/rootfs/lsd.py`) **se re-présentera à l'identique en 18** : à re-dériver sur le
lsd 22H390 [M0]. La collection sandbox iPadOS (M1 §1.5, greffe documentée DIFF.md) couvre le défaut
CommCenter/ptpd qui a tué les rounds 29/30 du 16 [S+E].

**SSV** : strings `ssv-seal-broken` présents (j42d@0x9aec9) ; le port boot sans seal livefs
(palera1n `ssv_required=false`, [E]) — rien de nouveau en 18.

---

## 6. Axe 6 — Activation / App Store

**Ce qu'on sait [E]** : sur 16, activation PASSÉE avec le patch UIK (`rootfs/activation.py` : 5 sites
d'appel réécrits + redirection `aks_system_key_operation` → stub `SecKeyCopySystemKey` + dylib
`n56-mobileactivation.dylib` qui sert des clés SEA de référence ; garde-fou `SOURCE_SHA256` du
mobileactivationd 20H392). App Store : non testé sur le compte principal par choix (j3:5015) ; le
mécanisme « dernière version compatible » est vivant fin 2026 (critere-youtube §2).

**Pour 18 [M0 → M3]** : mobileactivationd 22H390 est dans le rootfs AEA → re-dériver les sites UIK
(méthode identique : localiser les appels `aks_system_key_operation`/`SecKeyCopySystemKey`, patcher,
injecter la dylib, refaire le sha). Rien d'extractible aujourd'hui ; la seule préparation possible
est faite (méthode + adresses 16 documentées dans activation.py). Le delta attendu : le flux 18 peut
appeler des types de clés supplémentaires — se voit au premier boot en série.

**Ce qui est déjà prouvé pour le critère [S]** : SystemVersion déclarée 18.7.12 ≥ plancher YouTube/YTM
17.0 (vérifié iTunes API le 7 déc 2026, critere-youtube §1) ; deviceClass iPhone lu du DT n61ap →
les apps universelles (YouTube = universelle iPhone+iPad, §7 critere) s'installent ; le précédent 13.7
(rootfs iPad J96 sur iPhone 6) a eu **activation + App Store passés** [E].

---

## 7. Axe 7 — SpringBoard format iPhone : donor iPad vs donor iPhone 8

**La question posée : existe-t-il un donor iPhone 18 arm64 non-PAC ? — RÉPONSE : NON, vérifié ce jour
[S].** API ipsw.me v4 (8 déc 2026) : iPhone 8 (iPhone10,1), iPhone 8 Plus (iPhone10,2/10,4), iPhone X
(iPhone10,3) → **max 16.7.16 (20H392, signé)**, aucune ligne 17/18. iOS 18 = A12+ (XR/XS). **Le donor
iPad 7 (18.7.12) est donc le seul userspace 18 arm64 non-PAC qui existera jamais** — la question du
« meilleur donor » est close : c'est J171/J172, rootfs unique pour les deux.

**Conséquences UI [E+S]** : rootfs iPad = UIDeviceFamily 2, layout iPad sur 4,7" 750×1334 — précédent
tlfares 13.7 : ça boote, l'activation passe, les apps se lancent en compact ; l'overlay @2x du
n61-patcher (`ui_resource_profile: n71`, `targets/n61_ios13.py:44`) affinait ensuite. Pour 18 :
- **Premier boot : vanilla iPad UI, pas d'overlay** — c'est le moins risqué et conforme à la règle
  « vanilla d'abord » [recommandation].
- L'overlay @2x devra être **re-conçu** : le schéma 13.7 (`DefaultIconState-375w-667h~iphone.plist`,
  `KBLayouts_iPhone.dat`) n'existe plus tel quel — vérifié sur le rootfs iPhone 15.8.8 monté
  (SpringBoard.app = `Assets.car` + plists génériques, ~iphone disparu du nommage). Donateurs locaux
  disponibles : rootfs iPhone 15.8.8 (monté, @2x natif) et l'IPSW 16.7.16 local ; mais l'injection
  cross-génération (15/16 → SpringBoard 18) doit se valider fichier par fichier contre la structure
  réelle du donor 18 [M0 pour l'inspection, M5 pour la cosmétique].
- **Wallpapers HEIC adaptatifs : à éviter** (le gel documenté du 13.7 — fond noir assumé au 16,
  j3:5019).

---

## 8. Axe 8 — RAM/stockage post-install : est-ce que ça tient dans 1 Go/16 Go ?

**Données mesurées [S]** — tailles décompressées des volumes 18 (AEA root-headers, `m0/logs/proof_*.json`,
HMAC vérifiés) vs mesures 16 (rapport optimisation-n61-1gb, montages réels) :

| Volume | 16 (D21 16.7.16) | 18 (J171 18.7.12) | delta |
|---|---|---|---|
| rootfs OS (dmg décompressé) | 4 723 392 522 o | **6 845 104 128 o** | **+45 %** |
| cryptex SystemOS | 2 743 074 816 o (dmg 087-86588, mesuré zip local) | **3 963 617 280 o** | +44 % |
| AppOS | n/a (n'existait pas) | 16 777 216 o (clair) | nouveau |
| — dont contenu déployé System16 | rootfs du 4,9 Gio + cache 1,9 Gio ≈ **6,8 Gio** | voir dérivation ↓ | |

**Dérivation System18** (le port aplatit le cryptex dans System, [E] base_stream/dsc_deploy) :
- Contenu rootfs 18 déployé : 6,85 Go × facteur 16 (dmg 4,72 Go → du 4,9 Gio = ×1,04, decmpfs préservé)
  ≈ **7,1 Gio ± 5 %**.
- Cryptex SystemOS 18 : 3,69 Gio décompressés − `.symbols` (16 : 590 Mo ≈ 23 % du cryptex → 18 estimé
  **0,8–0,9 Gio**, à mesurer dès M0) ≈ **2,8–2,9 Gio**.
- AppOS : ~16 Mio. → **System18 vanilla ≈ 9,9–10,0 Gio** (incertitude ±0,5 Gio).

**Budget [donné mission] : 10,35 Gio libres (s4+s6 écrasés, s1/s2/s3 et l'orphan intouchés,
conteneur 14,9 Gio — J3-runbook:20).**

Verdict stockage : **vanilla, ça déborde à peine et Data18 n'a pas sa place** (reste ~0,3–0,4 Gio,
il faut 1,5–2 Gio pour le critère YouTube + caches). **Coupes indispensables AVANT premier boot**
(install-time, ramdisk, mécanisme prouvé `rd.sh rm` + dsc_deploy [E]) :
1. `.symbols` du dyld cache 18 : **0,8–0,9 Gio** (même geste que le 16).
2. `LinguisticData` hors en/fr : **~0,55–0,7 Gio** (16 : 526 Mo ; +45 % contenu).
3. `PreinstalledAssetsV2/RequiredByOs` : **~0,35–0,45 Gio** (16 : 336 Mo) — coupler aux coupes daemons.
4. `staged_system_apps` sauf App Store : **~0,3–0,5 Gio** (16 : 290 Mo ; iPad 18 stage probablement
   plus — iWork — à mesurer).
5. `usr/standalone/update` (UpdateBrain) : ~0,16–0,2 Gio. 6. `System/Library/Health` : ~0,11 Gio.
**Total coupes install-time ≈ 2,3–2,9 Gio → System18 ≈ 7,0–7,5 Gio → il reste ~2,9–3,4 Gio pour
Data18 + marge. Ça tient, mais l'ordre des coupes doit être gros-d'abord** (l'espace libre PENDANT
l'install compte — leçon J3 : ENOSPC à 13 %, j3:4804-4807 sur le MAC, mais la règle vaut pour la NAND).
Liste post-boot (après validation vanilla) : fonts CJK (~0,2 Gio), NanoTimeKit, apps optionnelles.
**Incertitudes assumées** : la taille `.symbols` 18, la vraie taille du contenu rootfs 18 (mesure à la
première extraction M0), le volume de staged apps iPad. Rien de tout ça ne peut inverser la conclusion
(les coupes ont 2 Gio de marge).

**RAM [E + dérivation]**. Base : le 16 tient 1 Go avec la table jetsam composée (watermark kernel N61
77 %, SB 330/260 D21 — le retune SB 130 du rapport optimisation n'est pas déployé et ça boote quand
même). Deltas 18 : contenu +45 %, daemons D21 489 plists → iPad 18.7.12 estimé **550–650** (à compter
au M0), frameworks plus lourds, UI iPad (plus de layers) — et surtout **YouTube en décodage LOGICIEL**
(16 = matériel via H264H8 → VXD393 ; 18 = pas de chemin VXD, frankenios §5 [S]) → +50–150 Mo et CPU
au lecture. Estimation idle System18 ≈ idle 16 **+150–300 Mo**. Prédiction : **boot OK** (le 16 boote à 1 Go avec
la même classe de tuning ; l'Apple TV HD (A8, **2 Go**) rend en permanence l'UI Metal complète de
tvOS 18.6 — l'écart 1 Go ↔ UI 18 est LA zone grise, aucune mesure absolue idle du 16 n'existe dans
les rapports), et **c'est le régime YouTube qui serre** : 360–480p attendu franc, 720p = à tester
(décodage logiciel + WebKit 18 + UI iPad sur A8). Mitigations = les
coupes de daemons du rapport optimisation (la même liste, labels à re-confirmer sur les plists 18 [M0])
+ retune SB inactive → 130 + ReduceMotion/Transparency au bootstrap. Jetsam compose : la base passe de
D21 à **J171** (entrée native du donor) + valeurs N61 — mécanisme `jetsam.py` inchangé [S].

---

## 9. Table des greffes IOKit pour M3 (kernel j42d 22M84 patché)

| # | Sous-système n61 | Attendu par userspace 18.7.12 (preuve : kernel ipad7c) | État j42d 22M84 | Action M3 | Statut |
|---|---|---|---|---|---|
| 1 | Sandbox collections | profils CommCenter(9)/ptpd(7)/healthd… | **absents** (M1 DIFF.md) | greffer collections ipad7c (adresses M1 §1.5) | prêt (M2/M3) |
| 2 | Trust caches | TC v2 24 o (trst 2830/trcs 89/trca 30) | machinery v2 ✓ (strings = ipad7c) | charger 3 TC Apple + étendre trustcache.py v1→v2 + insérer cdhash re-signés | **nouveau vs 16** |
| 3 | AGX userspace | (via bundle Metal) | kernel AGXG4P 30.4 ✓ | greffer AGXMetalA8+AGXGLDriver **tvOS 18.6** (AEA) | bloqué-M0 |
| 4 | WLAN | DEXT AppleBCMWLAN (strings @ipad7c:0xf8b909) | kext kernel ✓ + runtime DEXT ✓ | essayer le kext (prouvé 16), repli DEXT donor | à tester au boot |
| 5 | Tactile | AppleMultitouchSPI ✓ (29 strings j42d) | ✓ | personality C1,N61 (touch_personality, validé J3) | réutilisable tel quel |
| 6 | PMU/alim | AppleD2186PMU ✓ | ✓ | rien | OK |
| 7 | Baseband Mav10 | ConvergedIPCBB ✓ + AppleBasebandUserClient | ConvergedIPCBB ✓, HSIC ✓ | port_baseband (16) + CommCenter = axe sandbox | réutilisable |
| 8 | Audio CS42L67 | AE2 ✓ | AE2 ✓ + IOAudioCodecs ✓ | port_audio15 (16) | réutilisable |
| 9 | Caméra | H9CamIn (userspace iPad attend H9) | absent (comme 16.6) | port_camera (16) + overlay camera.py re-dérivé (userspace attend H9 ≠ n61 H10-era) | risqué, 16-proven |
| 10 | Touch ID | Mesa + IOBiometricFamily + BiometricServices | absents (comme 16.6) | greffe AppleMesaSEPDriver **depuis ipad7c local** ; Touch ID attendu MORT (sepOS 12.5.8) | cosmétique-sécurité |
| 11 | Rétroéclairage | AppleLMBacklight | absent | port_lmbacklight (16) | réutilisable |
| 12 | Capteurs (ALS/GPS/HDQ) | AppleALSColorSensor, EmbeddedGPS, HDQGasGauge | absents | port_als / GPS / port_hdq (16) | réutilisable |
| 13 | Stockholm (SIM pay) | AppleStockholmControl | absent | port_stockholm (16) | réutilisable |
| 14 | IPAppender | AppleIPAppender | absent | port_ipappender (16) | réutilisable |
| 15 | Oscar/motion | (SPU côté A10 — n61 = Oscar) | AppleOscar ×1 ✓ | port_oscar + motion.py (16) | réutilisable |
| 16 | SN2400/NFC | — | absent | port_sn2400 (16) | réutilisable |
| 17 | LockdownMode | AppleLockdownMode (29 strings ipad7c) | absent (comme 16.6 — pas une régression) | rien (feature opt-in) | accepter l'absence |
| 18 | GPU metrics | IOGPUFamily/IOGPUDeviceUserClient | IOAccelerator2/IOAccelMemoryInfo | rien (dégradation métriques) | accepter |
| 19 | AppOS | volume clair 16 Mio + TC trca | n/a | déployer le volume + son TC | **nouveau vs 16** |
| 20 | lsd entitlement | AMFI UC class deny (leçon 16) | mécanisme présent | re-dériver sur lsd 22H390 | bloqué-M0 |

---

## 10. Top-5 des risques du PREMIER boot (M4) — et leur signature de panne

1. **AMFI/TrustCache au lancement de launchd** — si M3 émet une TC au format/kernel-mismatch ou oublie
   les cdhash re-signés : launchd tué en boucle dès le start (16 : « failed MACF », rounds 29/30).
   Signature : série = kills AMFI répétés. Mitigation : TC v2 mesurées en main (§5), le userspace stock
   couvert par les TC d'Apple. **Probabilité : moyenne ; impact : boot mort ; bien outillé.**
2. **WLAN DEXT vs kext** — wifid 18.7.12 dans un monde DEXT contre notre kext kernel. Signature :
   Wi-Fi absent/mené en erreur au boot, reste du boot sain. **Probabilité : moyenne-faible (les deux
   interfaces coexistent dans la famille) ; impact : critère M5 (réseau requis), pas M4.**
3. **AGX userspace 18.6 vs framework 18.7.12** — driver tvOS rejeté par le framework iPad → écran
   noir après backboardd. Signature : SpringBoard process vivant, pas de rendu. Repli : duo AGX 16.6
   transplanté. **Probabilité : faible-moyenne ; impact : M4 visuel.**
4. **SEP/SKS premier boot (keybag/credential)** — un op inconnu des 9 nouveaux (73→82) appelé par
   keybagd 18 avec un format bumpé. Signature : erreurs SEP en série (type e007c00d/MBError 209 du 16),
   blocage avant SpringBoard. Mitigation : contrats M1 27/27 + v0 donor 19H422 ; formats = TODO M2.
   **Probabilité : moyenne ; impact : boot bloqué au keybag.**
5. **Jetsam/RAM au boot de SpringBoard 18** — table J171 (device 3 Go) non retunée + UI iPad sur
   1 Go → respring en boucle sous watchdog. Signature : cycles SB/watchdog-0. Mitigation : compose N61
   (mécanisme 16) + SB inactive retune DÈS l'install. **Probabilité : moyenne ; impact : boot instable.**

(Hors top-5 mais notés : slide-info cache [faible], LSE [couvert M1 16/16, prouvé 16], palera1n dyld
module [peut être désactivé pour M4].)

---

## 11. Verdict

**GO-CONDITIONNEL** pour le mix kernel tvOS 18.6 j42d + userspace iPadOS 18.7.12. Les contrats
statiques M1 sont solides, le pairing XNU est exact, et les deux vraies inconnues runtime de ce rapport
(format TC → **résolu par mesure** ; WLAN DEXT → **documenté avec repli**) ne sont pas des tueurs.
Les conditions : (1) M0 livre le déchiffrement (en très bonne voie — preuves du jour), (2) M3 exécute
la liste §9 dont **TC v2** et **coupes install-time** (§8 — sans elles le conteneur ne tient pas),
(3) premier boot en RAM-only avec série, avec le repli AGX 16.6 en poche.

*Écrit dans mix18/compat/ uniquement (work/ = 268 Ko d'artefacts : TC v2 extraites, iokit_map.json,
kernel_facts.json, scripts). Réseau total : ~13 Mo (AppOS 12 Mo + 3 TC + métadonnées). Aucun téléphone
touché, aucun processus persistant, aucun firmware rediffusé.*
