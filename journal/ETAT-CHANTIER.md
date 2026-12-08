# ÉTAT DU CHANTIER — iPhone 6 (n61) → iOS 18 — document de reprise

**Dernière mise à jour : 8 déc 2026, ~14h40.** Ce document permet à n'importe quelle session
(nouveau compte, nouveau LLM, nouvel orchestrateur) de reprendre le chantier sans perte.
Le style du projet : français, cash, sourcé, vérifier avant de bâtir, byte-exact ou rien.

## 1. La mission et où on en est

Objectif final : **iOS 18 réellement utilisable sur iPhone 6** (n61, iPhone7,2, A8/T7000,
16 Go NAND, 1 Go RAM). Critère : YouTube + YouTube Music natifs (exigent iOS ≥ 17).

Jalons :
- **J0-J2 FAIT** : recherche, hôte, port iOS 13.7 booté (rootfs iPad J96, activation passée).
- **J3 FAIT (8 déc)** : **iOS 16.7.16 booté et validé matériellement** (tactile, Wi-Fi, Metal/agx,
  audio OK ; Touch ID mort ; wallpaper noir attendu). Log complet : `notes/j3-install.log`.
  Le port est figé dans `backup-16.7.16/` (sha256 vérifiés) + publié sur GitHub.
- **M0-M2+audits FAIT (8 déc)** : le mur AEA cassé (clés HPKE + PEM public Apple), le kernel
  tvOS 18.6 patché pour n61 (101/101 byte-exact), la chaîne arm64 18.7.12 prouvée 0 PAC-TRAP,
  compat GO-CONDITIONNEL, storage/uimem/singleboot cartographiés.
- **VERDICT GO prononcé** : `mix18/VERDICT-M3-GO.md` (aussi sur GitHub à la racine).
- **M3A FAIT (8 déc ~15h)** : le boot pack iOS 18 est COMPIÉLÉ et VÉRIFIÉ offline — 6/6 img4
  signés (build/systems/18-1/), double build byte-identique, chaîne KC rejouée byte-exact par le
  flow, TC v2 avec les 3 caches Apple réelles, 13/13 tests (rejoués par l'orchestrateur) + le 16
  intact. Branche m3-n61-ios18 (4 commits), série de patches + RAPPORT-M3A.md publiés (b5cf53f).
- **M3B (install) : attend le GO explicite de tao** (la checklist détruit le slot 16-1 = iOS 16 ;
  s1 iOS 12 intact) + combo DFU. Checklist jour J : DFU → ramdisk → (GO) slots delete 16-1 →
  volumes → rootfs AEA (streaming, df-checks, 0,2 Gio de liberté) → build → boot → validation.
  Risque n°1 : ENOSPC au stream ; risque n°2 : le premier boot 18 sur A8 (SEP async, TC v2, wifid).
- **M3B (install sur le téléphone)** : attend le GO explicite du propriétaire + combo DFU.
  AUCUNE écriture téléphone sans son feu vert.

## 2. Carte des fichiers (~/Documents/iphone6-chantier/)

- `repos/refract/` — LE pipeline (fourche du projet CelestialSayuki/refract, nos branches).
  - Branche `j3-n61-ios16` : le port 16 qui MARCHE (ne pas modifier).
  - Branche `m3-n61-ios18` (créée par M3A) : l'intégration 18.
  - `ipsw/` : les IPSW + `ipsw/cache/` (dmgs décryptés 16) + `ipsw/cache/derived/` (les kernels,
    DT, dyld4k du 16). Le remote origin = CelestialSayuki (403 en push — publier via le repo n°3).
- `github-iphone6-ios-port/` — LE repo de publication (github.com/TaoEffects/iphone6-ios-port,
  pousse OK sur main). Tout y est archivé : rapports (racine + mix18-m0/-m1/-m2/-compat/-pacscan/
  -storage/-uimem/-singleboot/), patches (patches/), journal (journal/).
- `mix18/` — le chantier FrankeniOS 18 : RAPPORT-M1/M2, VERDICT-M3-GO.md, contracts/ (SKS/SEP/LSE),
  kernels/ (3 kernels bruts 22M84/22H390/22K160), m0/ (AEA : clés + scripts), m2/ (build18.py +
  verify18.py 101/101 + les .S), m3/ (M3A, en cours), pacscan/, compat/, storage/, uimem/,
  singleboot/, sandbox/, dt_xnu24/, tools/.
- `backup-13.7/`, `backup-16.7.16/` — les boot packs gelés + procédures de re-boot.
- `notes/` — J3-runbook.md, J3-jourJ-procedure.md, j3-install.log (868 Ko, la preuve),
  zips-retires-manifest.md (tout ce qui a été retiré du disque + sha1 + comment le récupérer).
- `rapports/` — les analyses historiques (frankenios-18, preuves-pac-ios17, optimisation-1gb, …).
- `outils/` — phase2_deletefs.py (le deletefs à gates, réutilisable), scripts PAC.

## 3. Les commandes vitales (à connaître avant tout)

```sh
# Re-booter le 16 (téléphone en DFU : Power+Home ~8 s, lâcher Power, garder Home ~5 s) :
cd ~/Documents/iphone6-chantier/repos/refract && git checkout j3-n61-ios16
sudo env REFRACT_DEVICE=n61 .venv/bin/python refract.py boot --system 16-1

# Rejouer les vérifications M2 (101 checks byte-exact) :
cd ~/Documents/iphone6-chantier/mix18/m2 && ~/Documents/iphone6-chantier/repos/refract/.venv/bin/python verify18.py

# L'IM4M du téléphone (son ticket A8) : repos/refract/state/n61/IM4M.bin (copie : backup-16.7.16/)
# Les clés AEA 18 : mix18/m0/data/KEYS.json ; le streaming prouvé : mix18/pacscan/tools/aea_stream.py
```

## 4. Règles DU CHANTIER (inviolables, héritées du brick S22)

1. **Aucune écriture sur le téléphone sans GO explicite du propriétaire** (tao). Jamais s1/s2/s3
   sans autorisation (s3 baseband = zone interdite définitive, s1/s2 = iOS 12 secours tant que
   le 18 n'est pas validé). Ne jamais modifier le firmware SEP/baseband physique.
2. **Vérifier la valeur exacte avant toute écriture irréversible** (gate de noms de volumes,
   preuve en main — cf outils/phase2_deletefs.py).
3. **Disque Mac serré** (~4-11 Go fluctuants, Google Drive tourne en parallèle) : df avant toute
   grosse op, plancher 1,5 Go, nettoyer les intermédiaires, manifeste des retraits à jour.
4. **Pas de boucles de surveillance, pas de sleep prolongés, pas de processus persistants.**
   Quand le téléphone demande un geste DFU : donner la commande à tao et FINIR SON TOUR.
5. **Byte-exact ou rien** : toute intégration doit être vérifiable/dérassemblable ; un claim hérité
   se re-vérifie avant de bâtir dessus (des rapports entiers ont été corrigés ainsi — le 6,96 GiB
   qui était en fait le 13.7, le RequiredByOs qui est du MobileAsset, les 3 champs AEA manqués).
6. **Pas de redistribution de firmware Apple** dans les livrables (scripts + rapports, jamais de
   binaires volumineux dans le repo GitHub).
7. Ne pas confondre validation statique et preuve matérielle — le premier boot 18 dira le verdict
   du SEP async, de la TC v2, de wifid (signatures de panne documentées dans compat §10).

## 5. Ce que M3A doit livrer (si reprise pendant/interrupt)

- La branche `m3-n61-ios18` (repos/refract) avec : target ios18, la chaîne KC intégrée
  (build18 comme transforms rejouables — test n°1 : le flow reproduit le kernel M2 byte-exact),
  strip_tv en peeling physique, trustcache v2 (les 3 TC Apple trst/trcs/trca + cdhashes
  re-signés), le pipeline rootfs AEA (streaming), le skip-list de coupes AU STREAM
  (storage §3 — ~3,2 Gio : .symbols, LinguisticData hors en/fr, staged apps, RequiredByOs
  AVEC ses daemons, update, Health/Assistant, PingFang), le jetsam install-time (uimem :
  compose J171 + watermark 77 + SB 150→130 + WebContent 840/840), le DT (natif n61 + dt_xnu24
  cave), les greffes compat §9 (sandbox blobs M1, AppOS+trca, Mesa, lsd), AGX (mécanisme
  préparé, extraction 18 réelle à l'install).
- Le boot pack compilé : `build/systems/18-1/` (boot_iBSS/iBEC/DT/KC/TC/logo img4 signés
  avec l'IM4M state/n61) — le slot 18-1 configuré s4/s6 (l'install remplacera le 16 APRÈS GO).
- `mix18/m3/RAPPORT-M3A.md` + la CHECKLIST PHASE B (le jour J avec le téléphone).
- Les tests : KC byte-exact, TC v2 sur les vraies TC, le 16 reste vert (suite n61 14 OK),
  skip-list, sanity du pack.

## 6. Les risques connus du premier boot 18 (top-3, signatures dans compat §10)

1. **Wait SEP asynchrone** (flux 0x6600db0, hooks wake dormants) — à qualifier au boot.
2. **TC v2 mal chargée** → launchd tué en boucle (boot mort, récupérable DFU).
3. **wifid 18 vs kext j42d** (prouvé à l'échelle 16, repli DEXT documenté).
Stockage : marge 0,0-0,5 Gio en dual-boot (acceptée par tao pour la validation) ; le singleboot
post-validation donne 1,19-2,19 Gio + système quasi-stock (rapport singleboot, 4 préconditions,
dont le snapshot donor `state/n61/donors/` à prendre pendant un ramdisk AVANT toute suppression
d'iOS 12).

## 7. Les comptes git

- `github-iphone6-ios-port` : TaoEffects, push OK sur main (tout est publié jusqu'à `83142e5`).
- `repos/refract` : origin = CelestialSayuki/refract (lecture seule pour nous, 403 en push) —
  publier les patchs via format-patch → le repo TaoEffects (précédent : patches/j3-n61-ios16.patch).
- Historique des commits locaux : refract j3-n61-ios16 (9b6fbe8 = anti-dup DMG), m3-n61-ios18 (M3A).

## 8. En vol au moment de l'écriture

- Sous-agent `mix18-m3a-integration` (session 3f459311) : TRAVAILLE. Ses messages arrivent à
  l'orchestrateur ; ses artefacts : repos/refract (branche m3-n61-ios18), mix18/m3/.
- Le téléphone : sous iOS 16.7.16, branché ou pas, INTOUCHÉ. iOS 12 stock en secours.
- PS5 : `ps5win` (192.168.1.18) hors ligne la plupart du temps (SSH timeout).
- Les 12 anciens sous-agents : idle, rapports relayés et publiés.
