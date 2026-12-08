# J2 — RUNBOOK install iOS 13.7 sur l'iPhone 6 (n61-ios13)

**Statut : prêt dès que les 4 IPSW sont téléchargés + le tel en DFU + la commande sudo lancée par tao.**

## Ce que fait `all` (vérifié dans le code, n56patcher.py + core/*)

1. `_ensure_iboot` — attend le **DFU** (« Waiting for DFU (use the Home and Power buttons)… »), décrypte iBSS/iBEC de l'IPSW 12.5.8 avec la clé GID du tel.
2. `ramdisk` — gaster pwn + boot du ramdisk SSH (déjà prouvé ce soir).
3. `extract-im4m` — lit l'APTicket du tel dans le NOR (`/dev/disk2`) → `state/IM4M.bin`.
4. `volumes` — **PREMIÈRE ÉCRITURE FLASH** : crée SystemB (s4) + DataB (s5) via le ramdisk. Avant ça : `validate_layout` vérifie tranches/superblocks ET **build SystemA == 16H88** (`verify_device_system`, montage RO de s1) → refuse sinon, avant toute écriture.
5. `rootfs` — stream le rootfs J96 (iPad mini 4, iOS 13.7) vers SystemB (étape sudo, « tens of minutes »).
6. `patch-rootfs` — overlays, keybags SEP, rôles APFS.
7. `build` — construit iBSS/iBEC/DT/TC/KC (host-side).
8. `boot` — attend le **DFU encore une fois**, identity guard (n61ap ✓), envoie la chaîne, `bootx` → **iOS 13.7 à l'écran**.

## Commande à coller par tao (Terminal, mot de passe admin demandé)

```sh
cd ~/Documents/iphone6-chantier/repos/n61-patcher
sudo .venv/bin/python n56patcher.py all --target n61-ios13 --workdir build/n61-current 2>&1 | tee ~/Documents/iphone6-chantier/notes/j2-install.log
```

## Gestes physiques demandés (le flow affiche quand)

- **Au lancement** : tel actuellement en ramdisk → combo **Home + Power ~8-10 s** (l'écran s'éteint, reset matériel), **lâcher Power, garder Home ~5 s**, lâcher → écran noir = DFU. Le flow détecte tout seul.
- **À l'étape boot** (après le build) : **re-combo DFU** (le tel sera éteint/ramdisk après patch-rootfs — le flow re-affiche « Waiting for DFU »).

## Ce qui peut arriver (et la réponse)

| Symptôme | Signification | Action |
|---|---|---|
| `SystemA build is XXXX; this profile requires 16H88` | Le tel n'est pas en 12.5.8 | Restauration Finder vers 12.5.8 (signé, IPSW déjà dans `ipsw/`), puis relancer `all` |
| `Unsupported APFS volume layout` | Layout APFS inattendu | S'assurer qu'aucune tentative précédente n'a créé des volumes ; restaurer si besoin |
| Tel écran noir au boot final | Panique kernel iOS 13 / patch raté | Re-DFU + `boot` seul (les volumes/install restent) ; logs série si besoin (iboot_tracer + câble DCSD) |
| Ça marche | Écran de code iOS 13.7 avec ressources iPhone 6s (N71) | Activer, tester Wi-Fi/App Store comme tlfares l'a documenté |

## Rails

- La restauration Finder reste le plan d'effacement/reset nucléaire à tout moment (12.5.8 signé, vérifié ce soir).
- Rien ne touche SystemA (s1) ni la baseband (s3) : le flow écrit uniquement s4/s5 (+ NOR pour l'APTicket en LECTURE — extract-im4m lit, n'écrit pas).
- Le téléphone est un appareil de labo consommable — la méthode de vérification reste néanmoins appliquée intégralement (guards du flow = plan vérifié).

---

## POST-MORTEM du run 1 (23:31-23:32)

- Réussi : checkm8, décryptage iBSS/iBEC, boot ramdisk, **extraction APTicket** (state/IM4M.bin, 5792 octets), validation layout + **build SystemA = 16H88 confirmée**, chargement SEP, **création SystemB (s4) + DataB (s5) chiffré**.
- Crash : `[ERROR] Remote command failed(255): dd if=/dev/rdisk0s1 …` — auth SSH refusée (« Permission denied » ×3) vers le ramdisk à la commande suivant la création de DataB. Ramdisk vérifié VIVANT juste après (ssh alpine OK sur port 2223, s4/s5 visibles).
- Cause probable : épuisement du sshd dropbear dans le ramdisk (sessions multiples : les vérifs J1 + le flow). Pas de corruption : le crash est AVANT tout stream rootfs.
- Correction : relancer `all` (create_volumes = idempotent : « s4/s5 already exist; skipping »). Règle nouvelle : **zéro SSH perso dans le ramdisk pendant que le flow tourne** — surveillance par le log uniquement.

## POST-MORTEM du run 2 (23:43-23:44)

- Mort à l'étape ramdisk : `Could not start iproxy on local port 2222 (bind(): Address already in use)` — l'iproxy du run 1 (PID 50718, **root**, orphelin du crash) tient le port.
- Fix sans root : `targets/n61_ios13.py` → `"ramdisk_port": 2224` (le code le lit, core/ramdisk.py:24). Le fantôme root sur 2222 devient inoffensif.
- Nettoyage optionnel plus tard (nécessite sudo) : `sudo pkill -f "iproxy 2222:22"`.

## POST-MORTEM run 3 + FIX STRUCTUREL (23:54-00:0x)

- Run 3 : ramdisk frais → SSH OK → IM4M ré-extrait → **mort à `dd skip=36` (lectures superblocks validate_layout)** avec le même refus d'auth SSH que le run 1. Vérifié ensuite : le sshd de CE ramdisk refuse TOUTE auth en permanence (ssh simple refusé), usbmuxd vivant. Pattern reproductible : ~30-40 connexions rapprochées = sshd mort à vie.
- Fix structurel appliqué dans `core/ramdisk.py` :
  1. `_ssh_base` → options `ControlMaster=auto`, `ControlPath=/tmp/n61rd-<port>.sock`, `ControlPersist=600` : **une seule connexion/auth multiplexée pour tout le flow**.
  2. `boot()` → nettoyage du socket master périmé à chaque boot de ramdisk.
  3. (port 2224 déjà en place, targets/n61_ios13.py — le tool standalone apfs_setrole.py hardcode 2222 mais n'est PAS dans le chemin du flow, vérifié.)
- Validations faites : py_compile OK, dry-run exit 0. Le test mux contre le ramdisk du run 3 a échoué mais SANS VALEUR (ramdisk déjà mort). Le fix se valide en réel au run 4.

## POST-MORTEM run 4 + FIX AUTO-GUÉRISON (00:0x)

- Reconstitution : run 3 (déjà sur port 2224) mort au dd → **son iproxy root (PID 68036) resté orphelin sur 2224** → run 4 mort au bind (« already in use ») AVANT d'avoir pu tester le mux. Le mux reste donc à valider en réel.
- Fix final appliqué (core/ramdisk.py start_proxy) : **pkill des iproxy fantômes sur notre port avant de binder** (le flow tourne en root, il peut tuer les orphelins root). Fin du whack-a-mole de ports : chaque futur échec ne laissera plus de cadavre bloquant.
- Etat tel : ramdisk vivant (chain du run 4 envoyé avant sa mort locale). Run 5 : combo DFU → tout enchaîne.

## POST-MORTEM runs 6-7 (stream) + FIX Espace (00:4x)

- Run 6 : stream mort tôt (dst=255, connection drop probable). Run 7 : **connexion tenue (dock blanchi !), src=0 (tout envoyé) mais dst=2** → vérifié EN DIRECT dans le ramdisk : **ENOSPC sur SystemB** (« No space left on device », test dd). Le tel 16 Go n'absorbait pas l'arbre.
- Découverte aggravante : le stream embarquait le **junk AppleDouble** de l'image HFS+ (fichiers `._*`, `.HFS+ Private Directory Data`) — ignorés de toute façon par le tar distant, mais gavés sur l'APFS. L'auteur (64 Go) n'a jamais vu ça.
- Fix (patches/rootfs/base_stream.py) : `COPYFILE_DISABLE=1` + excludes `._*`, `.HFS+ Private Directory Data`, `.Trashes`, `.fseventsd`. L'arbre réel (~6,3 Gio décompressés) doit tenir dans l'espace libre (~8 Gio).
- Le ramdisk du run 7 reste vivant/accessible pour diagnostic (ssh 2226) — le prochain run re-clear SystemB automatiquement.

## POST-MORTEM run 8 + DÉCISION RESTAURATION (01:3x)

- Run 8 : excludes OK (zéro junk ._* dans SystemB — vérifié en direct), mais ENOSPC à nouveau à ~13 % du tree (18 915 fichiers). Le budget est mathématiquement insuffisant : container 14,9 Gio − DataA (~7-8 Gio de données persos du tel, « rempli de merde » selon son propriétaire) − SystemA 4,2 Gio → ~1 Gio libre pour un arbre de 6,3 Gio.
- DÉCISION (feu vert utilisateur : pas de données à préserver) : **restauration Finder vers iOS 12.5.8** (signé) → container propre → ~8 Gio libres → l'arbre tient. Le flow gère lui-même la reprise post-restauration (IM4M à re-extraire, volumes à recréer — prévu dans le code).
- Étape préalable : rebooter le tel hors ramdisk (Power+Home 10 s) pour que Finder le voie en mode normal.

## Run 11 (02:2x) — fix Tunings après échec run 10

**Symptôme run 10** : patch-rootfs meurt à `rootfs.native_model_files` :
`Remote command failed(1)` sur `device_s1:Library/Audio/Tunings/N61` — le dossier
n'existe plus sur SystemA (`/mnt1`). Un run antérieur (post-effacement, pré-power-cycle)
l'avait copié sans erreur → c'est le **boot stock iOS 12** (après « Effacer contenu et
réglages ») qui purge `/Library` sur le volume système. Seul item `device_s1:` sous
`/Library` de tout le flow ; tous les autres (`/System`, `/usr`) passent.

**Vérification préalable** (notes/tunings-check.log) : dmg rootfs iOS 12
`038-87263-058.dmg` (2,7 Go) extrait de l'IPSW 16H88 vers `ipsw/cache/` (resté en cache,
réutilisé par le run), monté : `Library/Audio/Tunings/N61/{ANC,AU,Sidetone,VAD,VPV3}` ✓.

**Fix (2 patchs, syntaxe + AST validés)** :
1. `core/overlay.py` `parse_source` : profile `ipsw:n61:` autorisée (en plus n66/n71/j96).
2. `patches/rootfs/n56_model_files.py` : item Tunings sourcé `ipsw:n61:Library/Audio/Tunings/N61`
   si `native_profile == "n61"`, sinon `device_s1:` inchangé (n56 non cassé).

**Run 11 (dernier essai du jour)** : `n56patcher.py all` — ramdisk ✓, volumes skip
(s4/s5 existants) ✓, stream J96 en cours. À surveiller : `rootfs.finish` →
« Loading native SEP firmware » (SEP reset propre via boot stock de 02:09).

**Disque Mac** : 2 Go libres après extraction dmg — le run n'écrit plus rien de gros
(stream par SSH direct). Après succès : ~26 Go libérables (4 IPSW + dmg cache).

## Run 12 (02:45-03:00) — diagnostic SEP complet + DataB s6

**Run 11 (échec)** : tunings OK (fix IPSW), finish → mount s5 EPERM ×2 (le flow
retry automatique a re-pwn le DFU et retenté — même erreur). PAS un problème
de SEP : ping rc=0 en direct dans le ramdisk #2, et s2 (DataA stock) monte en
`protect` rc=0 avec le même keystore.

**Cause racine prouvée** : s5/DataB a été créée au run 1 avec sa clé volumique
enveloppée dans le BAG1 d'AVANT l'« Effacer contenu et réglages » d'iOS 12
(01:30). L'effacement a régénéré le BAG1 → clé s5 orpheline → EPERM à vie.
s5 = 5 blocs (vide), jamais écrite. s4/SystemB intact (7,4 Go streamés).

**Chirurgie effectuée** (outils/s5-surgery.py, backups dans notes/nxsb-backup-*) :
1. Retrait de l'entrée s5 du NXSB (bloc 52 puis bloc 0 après checkpoint noyau
   au démontage — LEÇON : le noyau écrit sa vue cache au démontage) :
   8 octets oid→0 + checksum Fletcher-64, backup + readback OK.
2. `newfs_apfs -A -P -v DataB` dans le ramdisk vivant (SEP vivant) : le noyau
   a servi sa vue STALE (5 volumes) au newfs → la nouvelle DataB atterrit en
   **s6**, pas s5. Le garde-fou du script a stoppé avant toute écriture de plus.
3. **s6 monte en `protect` rc=0** — DataB vivante contre le BAG1 actuel. SEP
   stable (3 pings rc=0 sur 15 min).

**Fixs code (tests 11/11 verts)** :
- `core/apfs.py` validate_layout : DataB paramétré s5 OU s6 (orphan s5 toléré,
  role 0, jamais montée). 2 nouveaux tests (accept s6 / reject 7 volumes).
- `targets/n61_ios13.py` : mounts.data_b 5→6, roles {3:0x80, 4:0x1, 6:0x40}.

**Run 13 = la bonne fenêtre** : patch-rootfs (réutilise le ramdisk vivant et
son SEP via ensure(), PAS de DFU au départ, PAS de re-stream — s4 intact) →
build → boot (1 combo DFU à « Waiting for DFU »). Si le téléphone reboot ou
est débranché avant : la fenêtre SEP est perdue, rejouer ramdisk + loterie.

## ★ RUN 14 — SUCCÈS (03:05-03:10, 8 déc 2026)

**iOS 13.7 (17H35) A BOOTÉ SUR L'IPHONE 6 (n61, A8/T7000).** Écran pomme →
barre → assistant de config iOS 13 (« Démarrage rapide », fond iOS 13) confirmé
par tao à ~03:10. Système : SystemB=s4 (rootfs J96 iPad Pro 9.7 13.7 + overlays
n71/n66/fairplayd/telephony/Cydia), DataB=s6 (chiffrée, BAG1 actuel, systembag
créé par create_systembag avec SEP vivant), rôles APFS écrits (s3=0x80, s4=0x1,
s6=0x40, orphan s5 role 0).

**Chaîne complète qui a marché** : gaster checkm8 → iBSS/iBEC patchés (kairos
root s4) → DT repack n61 → TrustCache → KC 13.7 patché → bootx → rd=disk0s1s4
avec amfi_get_out_of_my_way=1 cs_enforcement_disable=1.

**Pour re-booter 13.7** (tethered, à chaque allumage) :
```sh
cd ~/Documents/iphone6-chantier/repos/n61-patcher && set -o pipefail && sudo .venv/bin/python n56patcher.py boot --target n61-ios13 --workdir build/n61-current 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j2-install.log
```
Combo DFU à « Waiting for DFU ». Un reboot sans Mac = iOS 12 stock (SystemA
intact) — comportement voulu du dual-boot, récupérable à volonté.

**Bugs tués cette nuit (5)** :
1. Tunings /Library purgées par le boot stock post-effacement → sourcées ipsw:n61.
2. s5 orpheline (clé enveloppée dans le BAG1 pré-effacement) → remplacée par s6
   (nxsb surgery + newfs -P avec SEP vivant), validate_layout paramétré s5/s6.
3. SEP « unresponsive » ramdisk #1 = fw load impossible quand le SEP tourne déjà
   sous sepOS stock ; OK après reset DFU. (Diagnostic final : le SEP n'a jamais
   été le vrai problème, s5 si.)
4. cp -n du ramdisk = exit 1 silencieux sur skip → copy-if-missing réécrit
   (skip explicite des dirs existants, vraies erreurs I/O conservées).
5. Noyau APFS écrit sa vue cache au démontage → la chirurgie NXSB doit viser le
   checkpoint le plus récént après démontage (leçon pour toute édition brute).

**Ladder suivant** : J3 = iOS 16.7.16 (refract + PR#24 squelette non testé) →
mix 18-class (kernel tvOS J42d + userspace iPadOS 18.7.12) pour le critère
YouTube (YT/YTM exigent ≥ iOS 17). Voir VERDICT-ios17.md.

## Post-boot J2 — état final (03:15)

**Tout marche : écran, tactile, Wi-Fi, audio (sonneries = tunings N61 OK),
activation Apple passée, App Store non testé. Seule perte : Touch ID.**

Cause : sepOS = 12.5.8 (le seul existant pour T7000 — copié de SystemA par le
finish) vs userspace 13.7 → ABI SEP d'une génération d'écart, matching
d'empreintes mort. Code PIN OK. Pas réparable sous 13.7 (sepOS A8 plus récent
n'existe pas dans la ligne iOS 13).

**Piste de réveil pour l'étape 18-class** : kernel tvOS J42d (Apple TV HD =
A8/T7000) → l'IPSW tvOS 26.6.1 contient un sepOS j42d Darwin 25.6 — le
combiner avec le mix kernel/sepOS pour tenter Touch ID à nouveau. À documenter
dans J3.

Checklist restante : App Store, Cydia (dpkg au premier boot), batterie/charge.
