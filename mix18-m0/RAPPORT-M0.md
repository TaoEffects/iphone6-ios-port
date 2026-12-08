# RAPPORT M0 — Le « mur » AEA est une porte : CASSABLE LOCALEMENT, preuve complète

**Date :** 8 décembre 2026 · **Auteur :** session Mistral Vibe (mission mix18-M0-aea) · **Statut : finalisé**
**Périmètre :** aucune commande contre un téléphone, aucun contact USB ; écriture limitée à `mix18/m0/` ; aucun IPSW complet téléchargé (range-requests uniquement) ; aucun binaire firmware dans les livrables (prologues tronqués, clés, scripts, logs de preuve seulement).

---

## 0. Verdict, cash

**AEA est cassable localement, aujourd'hui, pour exactement les volumes dont le mix 18 a besoin — et c'est déjà prouvé, pas déduit.** Les 3 volumes AEA du mix (rootfs iPad 18.7.12, cryptex SystemOS iPad, rootfs tvOS 18.6) + le RecoveryOS tvOS sont **déchiffrés et vérifiés à 5 niveaux cryptographiques** (§4), dont un **décryptage complet + montage réel sur ce Mac** du volume `SapphireG22M84.J42dRecoveryOS` (tvOS 18.6, build 22M84) avec le binaire système `/usr/bin/aea` — critère du jalon M0 (« un dmg 18 monté sur le Mac ») atteint.

Le mécanisme, en une phrase : **chaque `.dmg.aea` transporte sa propre clé symétrique wrappée en HPKE dans son prologue** (champ `com.apple.wkms.fcs-response`), et **la clé privée de déwrapping (PEM EC P-256) est publiée par Apple sur un serveur public sans authentification** (`https://wkms-public.apple.com/fcs-keys/<key-id>` → 301 → `https://fcs-keys-pub-prod.cdn-apple.com/fcs-keys/<key-id>`, HTTP 200, `application/x-pem-file`).

Conséquence pour le plan : **le plan B 17.7 n'est plus motivé par l'AEA** (il reste vérifié et disponible, §7, comme fallback pour d'autres risques uniquement). **Le mix reste : kernel tvOS 18.6 (22M84) + userspace iPadOS 18.7.12 (22H390).** Le premier blocker restant n'est plus cryptographique mais **logistique : l'espace disque du Mac (~4,9 Go libres) pour l'extraction M3** (§8.3).

**Correction importante du dossier :** le rapport `rapports/frankenios-18-analyse.md` §2.2 concluai t « aucune clé dans le BuildManifest » (exact) mais n'avait vu que 2 des 5 champs de l'auth data (`com.apple.wkms.url`, `com.apple.wkms.auth-data`) — les 3 autres (`saksKey`, **`com.apple.wkms.fcs-response`**, **`com.apple.wkms.fcs-key-url`**) rendent le « mur » inopérant. La phrase « il faut soit une capture lors d'une restauration, soit la recherche WKMS » (§10.1) est **fausse** : la clé est dans le fichier + le PEM est public.

---

## 1. Les artefacts dont le mix 18 a besoin — statut mesuré

Inventaires re-dérivés par range-request sur les central directories (aucun IPSW téléchargé). Entrées `.dmg.aea` = **stockées sans compression** dans le zip (method 0) → le prologue AEA est lisible par range direct.

| Volume | Rôle (BuildManifest vérifié) | Taille .aea (zip) | Taille dmg interne | Statut M0 |
|---|---|---|---|---|
| `094-32804-046.dmg.aea` (iPad_10.2 18.7.12 22H390) | `OS` — rootfs System | 5 905 580 032 o | 6 845 104 128 o | **cassé, clé prouvée** |
| `094-33089-046.dmg.aea` (idem) | `Cryptex1,SystemOS` — **dyld cache** | 1 610 612 736 o | 3 963 617 280 o | **cassé, clé prouvée** |
| `094-32850-046.dmg` (idem) | `Cryptex1,AppOS` | 16 777 216 o | — | **clair** (pas AEA) |
| `043-17633-092.dmg.aea` (AppleTV5,3 18.6 22M84) | `OS` — rootfs System tvOS (**greffes AGX/GVA**) | 4 429 185 024 o | 7 593 787 392 o | **cassé, clé prouvée** |
| `043-17331-093.dmg.aea` (idem) | RecoveryOS (`SapphireG22M84.J42dRecoveryOS`, hors BuildManifest) | 159 383 552 o | 158 458 447 o | **décrypté + monté en preuve** |

Autres membres pertinents vérifiés : `Firmware/*.dmg.aea.mtree` (SystemVolumeCanonicalMetadata), `*.root_hash`, `*.trustcache` = **entrées zip claires déflatées** (extractibles par `zipfetch.py` tel quel, pas d'AEA dessus). Aucun champ de clé dans les BuildManifests (re-vérifié : les manifests ne portent que les chemins).

---

## 2. Cartographie du format AEA (implémentation de référence re-dérivée)

Sources : The Apple Wiki (format + crypto, <https://theapplewiki.com/wiki/Apple_Encrypted_Archive>), `blacktop/ipsw` `pkg/aea/{aea,decrypt,encrypt}.go` (MIT, copiés dans `m0/ref/ipsw-aea/`), `dhinakg/aeota` (`get_key.py`, copié adapté dans `m0/tools/aeota_get_key.py`). Tout ce qui suit a été revérifié sur nos fichiers réels.

**Prologue** (tout little-endian) :
```
[0:4]    magic "AEA1"
[4:8]    u32 ProfileAndScryptStrength : profile = bits 0-23, scrypt_strength = bits 24-31
[8:12]   u32 auth_data_len
[12:12+len]  auth data : suite de champs [u32 field_size][key\0value\0...]
puis : mainSalt[32] ; encRootHeader{ Hmac[32] ; Data[48] ; ClusterHmac[32] }
```
Nos 4 volumes : **profile 1** (`hkdf_sha256_aesctr_hmac__symmetric__none` — clé symétrique, pas de signature), scrypt_strength 0, auth_data_len 2088–2168.

**Champs d'auth data mesurés (les 5, dans l'ordre du fichier)** :
1. `com.apple.wkms.url` = `https://wkms.sd.apple.com` (endpoint privé/corporate — **inutile pour nous**)
2. `com.apple.wkms.auth-data` = blob base64 (données SAKS/wkms internes, contient un UUID de build et `0010-0001-0002`)
3. `saksKey` = JSON `{metadata:{applicationId:"wkms", environment:"prod", auth-data:<même blob>}}` (Secure Asset Key Store — chemin par-appareil, inutile pour nous)
4. **`com.apple.wkms.fcs-response`** = JSON `{"enc-request": b64, "wrapped-key": b64}` — la clé symétrique du fichier, encapsulée HPKE
5. **`com.apple.wkms.fcs-key-url`** = URL publique du PEM de déwrapping

**Profils** (wiki) : 0 = signé non chiffré (raccourcis .shortcut) · 1 = symétrique (**notre cas**) · 2 = symétrique signé · 3/4 = ECDHE (± signé) · 5 = scrypt. Le rootfs 18 = profile 1 (confirmé par mesure).

**Chaîne de dérivation** (implémentée et vérifiée dans `tools/aea_decrypt_head.py` / `tools/final_proof.py`, portage exact du Go) :
- `mainKey = HKDF-SHA256(ikm=clé_sym, salt=mainSalt, info="AEA_AMK"+u32le(ProfileAndScrypt))` (32 o)
- `rootHdrKey = HKDF-SHA256(mainKey, salt="", info="AEA_RHEK")` → 80 o : `MAC[32] + AESkey[32] + IV[16]`
- Preuve root : `HMAC-SHA256(MAC, ClusterHmac‖authData‖Data‖u64le(32+authLen)) == Hmac` ; puis `Data = AES-256-CTR(key, IV)` → root header : `FileSize u64, EncryptedSize u64, SegmentSize u32, SegmentsPerCluster u32, Compression u8, Checksum u8, pad[22]`
- Par cluster n : `ck = HKDF(mainKey, "AEA_CK"+u32le(n))` ; `material = HKDF(ck, "AEA_CHEK")` ; HMAC du header de cluster chaîné (cluster 0 vérifié contre `ClusterHmac` du root header)
- Par segment i : `segKey = HKDF-Expand(HKDF-Extract(ck), "AEA_SK"+u32le(i))` → HMAC du segment puis AES-256-CTR
- Mesuré sur les 4 volumes : `SegmentSize=1 MiB`, `SegmentsPerCluster=256`, `Compression=LZFSE`, `Checksum=SHA256`. `EncryptedSize` == taille exacte de l'entrée zip (contrôle indépendant).

**Terrains connexes cartographiés** : le blog Dataflow Forensics « ’tis the Season » (juin 2024) montre le même hexdump de prologue AEA avec les champs wkms (<https://df-f.com/blog/tistheseason>) ; le point X.com : « key management handled by a web app WKMS at wkms-public.apple.com (or wkms.sd.apple.com on corporate network) ». OTA delta 18.7.11→18.7.12 (iPad7,11) : **aucun `.dmg.aea`** (remplacements de fichiers directs — l'OTA delta ne repasse pas par les volumes). Les OTA majeurs 18.x contiennent des dmg.aea à clés par fichier avec le même mécanisme embarqué depuis 18.0 beta 3 (dhinakg). **L'appareil n'a pas besoin de « recevoir » des clés réutilisables : quiconque peut les obtenir statiquement — backup/OTA n'apportent rien.**

---

## 3. Le mécanisme FCS/WKMS — la clé est dans le fichier, le déwrapper est public

1. **HPKE unwrap (local)** : suite `DHKEM_P256_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM` ; `recipient = create_recipient_context(enc-request, PEM privé)` ; `sym = recipient.open(wrapped-key)`. L'échec du tag AEAD est une preuve d'authenticité : les 4 unwraps sont passés du premier coup.
2. **Le PEM est servi publiquement** : `GET https://wkms-public.apple.com/fcs-keys/<key-id>` → 301 → `https://fcs-keys-pub-prod.cdn-apple.com/fcs-keys/<key-id>` → **HTTP 200, `application/x-pem-file`, aucune authentification**. Exemple (22H390) : réponse 241 o `-----BEGIN PRIVATE KEY-----` EC P-256 (PKCS#8/SEC1), `last-modified: Thu, 05 Nov 2026` (= 4 jours avant la release 22H390 du 9 nov).
3. **Granularité** : PEM **par release** (les 2 volumes iPad partagent le key-id `n1x5MUK3…`, les 2 tvOS `JVS2Unw_…`), clé symétrique **par fichier** (les wrapped-keys donc les clés sym diffèrent entre rootfs et cryptex). Cohérent avec la doc blacktop (« 2 nouvelles clés par release : 1 iOS, 1 macOS »).

Outillage existant confirmé fonctionnel sur macOS arm64 : `/usr/bin/aea` (natif, présent sur ce Mac — **c'est lui qui a servi la preuve finale**), `blacktop/ipsw` (`ipsw fw aea`, `ipsw mount fs --pem-db`, base embarquée de 376 PEM mais **figée mi-2024** — nos 3 key-ids y sont absents, le CDN Apple reste la source primaire), `dhinakg/aeota` (get_key.py = le mécanisme ci-dessus, ciblé OTA).

---

## 4. Preuves (reproductibles — `logs/final_proofs.jsonl`)

Chaque volume a passé **5 niveaux** : (1) HPKE unwrap OK, (2) HMAC root header, (3) HMAC cluster 0, (4) HMAC segment 0, (5) checksum SHA256 du segment 0 décompressé vs header. Chaque HMAC est une égalité HMAC-SHA256 sur données réelles (faux positif ≈ 2⁻²⁵⁶).

```
iPad 18.7.12 rootfs 094-32804-046.dmg.aea (OS/System)        ALL VERIFIED
iPad 18.7.12 cryptex 094-33089-046.dmg.aea (Cryptex1,SystemOS) ALL VERIFIED
tvOS 18.6 rootfs 043-17633-092.dmg.aea (OS/System j42d)      ALL VERIFIED
tvOS 18.6 043-17331-093.dmg.aea (RecoveryOS j42d)             ALL VERIFIED
```
Détails par volume (extrait `final_proofs.jsonl`) : rootfs iPad → `file_size 6 845 104 128`, `encrypted_size 5 905 580 032` (= entrée zip exacte), segments 1 MiB × 256, LZFSE, SHA256 ; segment 0 : 18 521 o compressés → 1 MiB, premiers octets `9321b617a75b2333 0100000000000000` — **format identique au rootfs dmg clair 16.7.16 local** (`087-86588-047.dmg` commence par `4b1b0e26160ad77b 0100000000000000`).

**Preuve de bout en bout (décryptage complet + montage)** — RecoveryOS tvOS 18.6 :
```sh
.venv/bin/python3 tools/fetch_member.py "$TV_URL" 043-17331-093.dmg.aea data/full_…dmg.aea   # 159 Mo, seul gros téléchargement
/usr/bin/aea decrypt -i data/full_043-17331-093.dmg.aea -o data/decrypted.dmg \
    -key-value 'base64:u7aaJvNMwe7a+lhPGlojYRQCkmk8vDEKpTIKmpQbqZ0='    # 0,04 s, exit 0
#   → 158 458 447 octets (== file_size du root header)
#   → trailer "koly" authentique ; hdiutil : « Whole_Disk : vérifiée CRC32 $87554A6C » (checksum Apple OK)
#   → format ULFO (UDIF LZFSE) ; diskutil mount → volume « SapphireG22M84.J42dRecoveryOS »
#   → /System/Library/CoreServices/SystemVersion.plist :
#      ProductName=Apple TVOS, ProductVersion=18.6, ProductBuildVersion=22M84, ReleaseType=Darwin Recovery
```
Le checksum CRC32 **d'Apple** a vérifié le dmg que **notre clé** a produit : la clé est la clé d'Apple, pas une approximation. Fichiers supprimés ensuite (disque rendu).

**Durabilité testée** : la clé de tvOS 18.2.1 (22K160, release jan 2025, ~2 ans) est **toujours servie** (HTTP 200, `last-modified: 16 Jan 2025`) avec son propre key-id `qEEN24gq…` — le CDN ne purge pas les clés des vieilles releases (logique : elles servent au restore). Nos PEM + clés symétriques sont archivés dans `data/KEYS.json` + `data/*.pem` (redondance locale indépendante d'Apple).

---

## 5. Les clés (faits, pour M3) — `data/KEYS.json`

| Volume | key-id (fcs-key-url) | Clé symétrique (base64) |
|---|---|---|
| iPad 18.7.12 `094-32804-046.dmg.aea` (OS) | `n1x5MUK3vCrAe8QQGJTC_rQlj8MBymzgchViA43Odgk=` | `base64:ocegAS0LivP+9VoVsmMT7qMZQgZSBSdnv6fz0bfKXg8=` |
| iPad 18.7.12 `094-33089-046.dmg.aea` (Cryptex1,SystemOS) | idem | `base64:jVV+iWETXrpQAqnhhSe42SMdqYHZd5HPLWRqL5475bA=` |
| tvOS 18.6 `043-17633-092.dmg.aea` (OS) | `JVS2Unw_zQfnGFpUIY5B_kZk5SdT2dOAesBDarIUFn4=` | `base64:famI4sXhTICczurzwtjGBdfX6My4ibfnpfw2Pm3vmxo=` |
| tvOS 18.6 `043-17331-093.dmg.aea` (RecoveryOS) | idem | `base64:u7aaJvNMwe7a+lhPGlojYRQCkmk8vDEKpTIKmpQbqZ0=` |

Avec, par sécurité : `key_hex` de chaque clé, sha256 des PEM, URLs complètes dans `data/KEYS.json`. Ces clés se re-dérivent de zéro (prologue → fcs-key-url → GET → HPKE) par `tools/unwrap_key.py` si Apple disparaissait du CDN.

---

## 6. Pourquoi l'analyse initiale voyait un mur (traçabilité de l'erreur)

`frankenios-18-analyse.md` §2.2 a dumpé 2 048 o du header et grepé les attributs visibles en clair → n'a retenu que `com.apple.wkms.url` + `com.apple.wkms.auth-data` (les 2 premiers champs), en concluant « clés en dépôt chez Apple » via wkms.sd.apple.com. **Les champs 4-5 (fcs-response/fcs-key-url) sont plus loin dans le blob** (auth_data_len = 2 088–2 168 o, le champ fcs-response commence à ~1,7 Ko) et sont les seuls qui comptent. Aucun drapeau sur le reste du dossier : le §3 (pairing XNU), §4 (SKS), etc. sont réputés vérifiés byte-exact et hors périmètre M0.

---

## 7. Plan B 17.7 — vérifié, et son statut change

**Re-vérifié** (central directory de `iPad_10.2_17.7_21H16_Restore.ipsw`, 6 859 455 047 o) : **zéro `.dmg.aea`** — `044-17597-018.dmg` (rootfs, 5 148 839 764 o, stocké **clair**), `044-18090-018.dmg` (cryptex, 3 303 014 400 o déflatés, **clair**), `044-18038-018.dmg` (AppOS, clair), ramdisk/`044-18147-018.dmg` clairs. Le plan B pipeline reste donc utilisable tel quel si besoin.

**Mais son unique avantage démontrable (dmgs clairs) est maintenant sans objet** : le pipeline 18 est débloqué. Suivant `frankenios-18-analyse.md` §9 (17.7 n'apporte rien côté boot/ABI, coûte un an de marge App Store, et il faudrait re-dériver les contrats M1 pour XNU-10063/22H16) — **recommandation : abandonner 17.7 comme plan A-pipeline ; le garder en fallback froid uniquement si un mur non-AEA apparaissait en M4/M5** (activation, App Store, SpringBoard). Le mix cible reste kernel tvOS 18.6 + userspace iPadOS 18.7.12.

---

## 8. Méthode exacte recommandée pour M3

### 8.1 Les volumes à extraire (ordre)
1. **`094-33089-046.dmg.aea`** (cryptex SystemOS iPad) — dyld cache du train 22H390 : première extraction recommandée (3,96 Go décompressé), pour `avgestalt` (entrée J171), `dsc_resign` 4K, vérifs preuves-pac différées.
2. **`094-32804-046.dmg.aea`** (rootfs iPad) — System volume du mix (6,85 Go décompressé).
3. **`043-17633-092.dmg.aea`** (rootfs tvOS) — greffes userspace AGX A8 / GVA / bundles décodeur (7,59 Go décompressé).
4. `094-32850-046.dmg` (AppOS, **clair**) et `Firmware/*.mtree/.trustcache/.root_hash` : par `zipfetch.py` comme en M1.

### 8.2 Commandes (clés dans `data/KEYS.json`)
```sh
# a) décryptage natif (le plus rapide — 0,04 s pour 159 Mo mesuré, ~2-4 s attendus par Go) :
/usr/bin/aea decrypt -i <vol>.dmg.aea -o <vol>.dmg -key-value 'base64:<sym_key_b64>'
hdiutil attach -readonly <vol>.dmg        # ou ipsw mount fs

# b) sans rien télécharger entièrement : streamer depuis l'IPSW distant
#    (les .dmg.aea sont stockés sans compression dans le zip → range direct) :
#    blacktop/ipsw : ipsw extract --dmg sys <ipsw> ; ipsw fw aea --key-val 'base64:…' <vol>.dmg.aea
#    ou ipsw mount fs --key-val … (montage direct depuis l'IPSW, partialzip streaming)

# c) re-dériver une clé depuis zéro (n'importe quel build 18+, n'importe quel appareil) :
.venv/bin/python3 tools/ziphead.py <URL_IPSW> head <vol>.dmg.aea /tmp/h.bin 65536
.venv/bin/python3 tools/unwrap_key.py /tmp/h.bin data/fcs_key_<release>.pem   # PEM = GET fcs-key-url
```
`aea decrypt` fonctionne sur ce Mac (macOS 27.3 arm64, `/usr/bin/aea` natif) — **vérifié, pas supposé**.

### 8.3 Contrainte disque (le vrai blocker M3, pas l'AEA)
Décryptats nécessaires : 3,96 + 6,85 + 7,59 ≈ **18,4 Go** ; en traitant volume par volume et en supprimant le `.dmg.aea` source après usage, le pic = ~14,5 Go (rootfs tvOS : 7,6 décompressé + 4,4 AEA). **Ce Mac a 4,9 Go libres.** Options, par ordre de préférence :
1. **`ipsw mount fs`** (ou équivalent maison : les outils M0 savent lire le root header et les offsets de clusters par range) : montage depuis l'IPSW distant, extraction **sélective** des seuls fichiers utiles (dyld cache, mobileactivationd, tables Gestalt, bundles AGX/GVA) — empreinte disque ≈ taille des seuls fichiers extraits.
2. Libérer ≥ 25 Go sur le Mac (ou disque externe) et dérouler a) volume par volume.
3. Décryptage segment-par-segment en streaming (nos outils font déjà segment 0 ; généralisation directe : root header → offsets → range + AES-CTR par segment).

---

## 9. Consommation réseau/disque de M0 (contraintes respectées)

- **Réseau total ≈ 205 Mo** : central directories+tails (9 requêtes ≈ 38 Mo), heads AEA (5 × ≤ 2 Mo), BuildManifests ×2 (31 Ko compressés), **un seul gros tirage : `043-17331-093.dmg.aea` complet 159 Mo** (cobaye du montage), PEM ×3 (723 o), fcs-keys.gz ipsw (63 Ko), pages doc.
- **Disque** : point haut = 321 Mo (AEA 159 + dmg 158), **tout supprimé**. État final de `m0/` : `data/ 560 Ko` (prologues tronqués 2 100–2 180 o, PEM ×3, KEYS.json, BuildManifests, logs preuves) + `tools/ 80 Ko` + `logs/ 256 Ko` + `ref/ 60 Ko` + `.venv/ 28 Mo` (pyhpke+cryptography — supprimable, reinstallable par `requirements.txt`). df après : 4,9 Go libres (inchangé).
- Aucun IPSW complet téléchargé. Aucun processus persistant, aucune boucle. Aucune écriture hors `mix18/m0/`.

## 10. Outils livrés (`m0/tools/`)

| Fichier | Rôle |
|---|---|
| `ziphead.py` | range-requests sur IPSW distant : `list` / `extract` (petites entrées) / `head` (N premiers octets d'une entrée, STORED ou déflatée) |
| `fetch_member.py` | tirage d'une entrée complète (avec garde-fou `--max-bytes`) |
| `parse_aea_prologue.py` | dump des 5 champs d'auth data d'un prologue AEA |
| `unwrap_key.py` | HPKE unwrap : prologue + PEM → clé symétrique |
| `aea_decrypt_head.py` | vérification cryptographique d'un head AEA (root header / cluster 0 / segment 0), décompression LZFSE via `outils/lzfsedec` |
| `final_proof.py` | preuve 5 niveaux en une commande (utilisée pour `logs/final_proofs.jsonl`) |
| `aeota_get_key.py`, `aeota_read_headers.py` | copies de référence de dhinakg/aeota (MIT) |

## 11. Sources

- Requêtes mesurées (8 déc 2026) : CDN Apple range-requests citées §1/§4 ; `api.ipsw.me/v4/device/{AppleTV5,3,iPad7,11}?type=ipsw|ota` ; `GET https://wkms-public.apple.com/fcs-keys/{n1x5MUK3…,JVS2Unw_…,qEEN24gq…}`.
- Format/mécanisme : The Apple Wiki « Apple Encrypted Archive » (<https://theapplewiki.com/wiki/Apple_Encrypted_Archive>) ; `blacktop/ipsw` `pkg/aea/` (<https://github.com/blacktop/ipsw>, guide <https://blacktop.github.io/ipsw/docs/guides/aea/>) ; `dhinakg/aeota` (<https://github.com/dhinakg/aeota>) ; Dataflow Forensics « ’tis the Season » (<https://df-f.com/blog/tistheseason>).
- Locaux : `rapports/frankenios-18-analyse.md` (§2.2 à corriger, §9, §10.1), `mix18/tools/zipfetch.py`, `mix18/kernels/EXTRACTION.md`, `outils/lzfsedec`, `repos/refract/ipsw/iPhone_5.5_P3_16.7.16` (comparatif dmg clair).

*Mot de la fin : le « mur AEA » n'était pas un mur mais un cadenas dont la clé est scotchée dessus — wrappée dans le fichier, déwrappable avec un PEM qu'Apple sert publiquement depuis deux ans sans authentification. M0 est levé ; le mix 18 garde son plan d'origine.*
