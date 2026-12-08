# J1 — BOOT RAMDISK SSH 12.5.8 : RÉUSSI (2026-12-07, ~23h15-23h30)

Chaîne exécutée : DFU pwné → iBSS/iBEC patchés (iBoot64Patcher) → DeviceTree → trustcache → ramdisk SSH → kernelcache patché (KPlooshFinder : AMFI/trustcache/vnode/snapshot-off) — signé avec le ticket générique 0x7000.shsh fourni par SSHRD_Script.

Preuves :
- Création : pzb (range-requests, pas d'IPSW complet), "Patching completed successfully", krnl/dtre/trst/rdsk générés.
- Boot : barre irecovery → 100 %, « Device should now show text on screen ».
- SSH via iproxy 2222:22, mot de passe alpine :
  `Darwin localhost 18.7.0 Darwin Kernel Version 18.7.0: ... xnu-4903.272.5~1/RELEASE_ARM64_T7000 iPhone7,2`
- APFS visible : disk0s1 (container), disk0s1s1 (SystemA iOS 12), disk0s1s2 (Data), disk0s1s3 (baseband) — layout 16 Go propre.
- AUCUN volume monté (mnt1-7 vides), AUCUNE écriture flash. Zéro NVRAM (le setenv/saveenv du script est uniquement dans le sous-chemin « reset », jamais exécuté).

État : le tel tourne en ramdisk (console texte à l'écran = normal). Sortie : reboot boutons (Power+Home ~10 s) → il reboote iOS 12.5.x d'origine, comme si de rien n'était.
