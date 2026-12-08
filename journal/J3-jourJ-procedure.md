# J3 — Procédure jour J : install iOS 16.7.16 sur n61 (remplace le 13.7)

Pré-requis vérifiés (8 déc matin) : boot pack compilé hors matériel, TC complet,
producteurs host-side passés, slot 16-1 créé (s4/s6), IM4M en état, téléchargements
IPSW en place. Durée estimée totale : ~45-60 min dont ~25 min de stream.

## Phase 0 — pré-flight (5 min, sans geste)

FAIT le 8 déc 12:20 : dmgs os/j42d/natif PRÉ-EXTRAITS et testés (l'install n'extrait
plus rien, ~10 Go évités au pire moment), zips AppleTV+iPad retirés (sha1 dans
notes/zips-retires-manifest.md), 6 Go libres. ↓ Vérifications rapides :

```sh
cd ~/Documents/iphone6-chantier/repos/refract
REFRACT_DEVICE=n61 .venv/bin/python refract.py slots list          # 16-1 doit exister
ls build/n61-ios16-20H392/current/                                 # boot pack complet
# vérifier: boot_iBSS/iBEC/DT/TC/KC.img4 présents
```

## Phase 1 — ramdisk (GESTE DFU #1)

```sh
REFRACT_DEVICE=n61 .venv/bin/python refract.py ramdisk 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j3-install.log
```
À l'affichage de « Waiting for DFU » : **combo DFU** (Power+Home ~8 s → lâcher Power,
garder Home ~5 s → écran noir). Le ramdisk SSH monte (port 2224, alpine).

## Phase 2 — suppression des volumes 13.7 (point de non-retour)

Vérifs AVANT (dans le ramdisk, en SSH) :
- SEP vivant : `seputil --ping` → rc=0 (sinon power-cycle + re-ramdisk, cf J2)
- Montages propres : s1 monté ro, s4/s6 NON montés.

Puis (remplace définitivement le 13.7 — le rollback devient : restauration
12.5.8 Finder OU ré-install 13.7 depuis n61-patcher) :

```sh
/sbin/apfs_deletefs /dev/disk0s1s4
/sbin/apfs_deletefs /dev/disk0s1s6
ls /dev/disk0s1s*    # ne doit plus lister s4 ni s6 ; s5 (orpheline) reste ignorée
```

## Phase 3 — identification + install (GESTE DFU #2 au boot)

```sh
REFRACT_DEVICE=n61 .venv/bin/python refract.py slots identify 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j3-install.log
sudo REFRACT_DEVICE=n61 .venv/bin/python refract.py all --system 16-1 2>&1 | tee -a ~/Documents/iphone6-chantier/notes/j3-install.log
```
Le `all` : volumes neufs sur s4/s6 (fsindex 3/5) → stream rootfs D21 avec decmpfs
préservé (~25 min) → overlays → TrustCache → boot pack → boot. **À l'étape boot :
combo DFU #2** quand il l'affiche.

## Phase 4 — optimisations 1 Go/16 Go (post-install, avant 2e boot)

Une fois le premier boot atteint (ou directement via le ramdisk avant boot) :
1. **Jetsam SpringBoard** : `InactiveSoftMemoryLimit 260 → 130` (plist sur Data16).
2. **Coupes daemons** (~45 : Siri, analytics, Spotlight indexation, photoanalysis,
   cloudd…) — liste exacte dans rapports/optimisation-n61-1gb.md §Q2, via
   `launchctl` + plists disabled; vérifier après chaque lot que SpringBoard,
   mediaserverd, wifid, btOUnd vivent.
3. **Prune stockage** (1,45 Gio, ordre décroissant, mesure fsck après sync —
   §Q3 du rapport) : LinguisticData hors en/fr 526 Mo → RequiredByOs 336 →
   staged apps 290 → UpdateBrain 161.
NOTE : à la première install, ne faire QUE les coupes Q1+Q2 (les daemons)
pour ne pas brouiller le diagnostic d'un éventuel échec de boot. Le prune
après validation du boot.

## Phase 5 — checklist de test matériel (dans l'ordre)

| # | Test | Attendu | Si KO |
|---|---|---|---|
| 1 | Boot jusqu'à SpringBoard | écran d'accueil iOS 16 | verbose -v à l'écran : noter la dernière ligne |
| 2 | Tactile | défile le springboard | DT touch → capture log |
| 3 | Wi-Fi | joint le réseau | wlan hashstore → log |
| 4 | Audio | sonnerie | tunings/CS42L67 → log |
| 5 | **Touch ID** | Réglages→Touch ID accepte une empreinte | si module jamais remplacé : doit marcher (doc n56/16) |
| 6 | App Store | ouvre, se connecte | activation → log mobileactivationd |
| 7 | YouTube (dernière compatible 16) | installe depuis l'historique d'achats | MobileGestalt |
| 8 | Batterie/charge | pourcentage stable | SN2400 driver |

## Rails de sécurité (inchangés)
- SystemA (s1) JAMAIS écrit — iOS 12 stock bootable à tout moment.
- DFU récupérable à 100 % (checkm8 ne grave rien).
- Pire cas : restauration Finder 12.5.8 (signé) → tout reprend de zéro.
- Aucune écriture sans vérifier la cible (checklist S22 — J3-runbook.md).
