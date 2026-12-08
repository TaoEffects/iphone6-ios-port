# J0 — GO/NO-GO : RÉUSSI (2026-12-07, ~23h11-23h13)

Chaîne : iPhone 6 (n61ap, CPID 0x7000, ECID 0x0011098c10ebe826) → câble USB-C→Lightning → station Dell WD19S → Mac Apple Silicon (macOS 27.3).

1. [23:10:10] Tel allumé s'énumère en continu : `iPhone@01110000` — câble + dock font les données.
2. [23:11:12] Après combo DFU (Home+Power 8-10 s, lâcher Power, garder Home ~5 s) : `Apple Mobile Device (DFU Mode)@01110000` — écran noir, mode DFU.
3. `irecovery -q` : CPID 0x7000 · BDID 0x06 · SRTG iBoot-1992.0.0.1.19 · MODE DFU · PRODUCT iPhone7,2 · MODEL n61ap · NAME iPhone 6.
4. `gaster pwn` : RESET/SETUP/SPRAY/PATCH → « Now you can boot untrusted images. » — checkm8 réussi du premier coup.
5. `irecovery -q` : `PWND: gaster` confirmé.

Classification : tout est 🟢 lecture seule ou 🔵 RAM-only. AUCUNE écriture flash. Le tel reste en DFU pwné ; un simple reboot (Power+Home 8 s) le rend à iOS 12.5.8.

Notes : le câble USB-C→Lightning + dock Dell a fonctionné sans replug ni hub (contraste avec la recommandation USB-A de checkra1n/palera1n — ça passe sur ce setup, à retenir en cas d'échec futur : replug ou câble USB-A).
