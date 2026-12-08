#!/usr/bin/env python3
"""J3 Phase 2 — suppression des volumes 13.7 (s4/s6) dans le ramdisk SSH.

Réplique EXACTE de core/slots_device.py:delete_slice du flow refract :
  1. SEP vivant requis (apfs_deletefs sur volume chiffré attend en silence sans SEP,
     documenté dans le code : « SEP 没起来时会一直等，不报错 »).
  2. Démontage de tous les points de montage de la slice.
  3. /sbin/apfs_deletefs → sortie doit contenir « Successfully deleted ».
  4. Re-vérification : le volume ne doit plus exister dans le conteneur.

GATE S22 (leçon du brick) : avant TOUTE écriture irréversible, la table des volumes
est imprimée ET validée — s4/s6 doivent porter les noms du 13.7 (pas le stock,
pas le slot 16-1), s1/s2/s3 intacts. Toute anomalie → ABORT sans rien écrire.

Aucune boucle de surveillance : essais bornés, sortie immédiate. L'iproxy est tué
dans le finally, quoi qu'il arrive.
"""
import os
import subprocess
import sys
import time

REPO = os.path.expanduser("~/Documents/iphone6-chantier/repos/refract")
sys.path.insert(0, REPO)

PORT = 2224
SSHPASS = os.path.join(REPO, "tools/SSHRD_Script/Darwin/sshpass")
IPROXY = "/opt/homebrew/bin/iproxy"
SSH_BASE = [SSHPASS, "-p", "alpine", "ssh",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10",
            "-p", str(PORT), "root@localhost"]
DELETE_TOOL = "/sbin/apfs_deletefs"


class Sh:
    """Même contrat que core/ramdisk.py Ramdisk.sh : stdout en bytes, check=fatal."""
    def __call__(self, cmd, **kw):
        return self.sh(cmd, **kw)


    def sh(self, cmd, data=None, check=True, timeout=120):
        r = subprocess.run(SSH_BASE + [cmd], input=data, capture_output=True,
                           timeout=timeout)
        if check and r.returncode != 0:
            raise SystemExit(f"ÉCHEC commande ramdisk (rc={r.returncode}): {cmd}\n"
                             f"{r.stderr.decode(errors='replace')[:400]}")
        return r.stdout or b""

    def umount(self, mnt):
        self.sh(f"/sbin/umount {mnt}", check=False)


class Ctx:
    """Shim minimal pour core.apfs.Apfs (n'utilise que ctx.ssh et ctx.wk)."""
    def __init__(self):
        self.ssh = Sh()

    def wk(self, name):
        return os.path.join(REPO, "build", "phase2", name)


def seputil_ping(sh):
    out = sh("/usr/libexec/seputil --ping 2>&1", check=False).decode(errors="replace")
    if "ping failed" in out.lower():
        raise SystemExit(f"SEP NE RÉPOND PAS : {out.strip()[:200]}\n"
                         "→ power-cycle + re-ramdisk (cf leçon J2). AUCUNE écriture faite.")
    print(f"[OK] SEP vivant : {out.strip()[:60]}")


def ensure_sep(sh):
    """Réplique de core/ramdisk.py:ensure_sep — branche s1 (firmware natif).
    Ping OK → rien. Sinon : monte s1 ro si besoin, seputil --load, re-ping.
    Échec au re-ping → abort (power-cycle + re-ramdisk)."""
    if "ping failed" not in sh("/usr/libexec/seputil --ping 2>&1", check=False).decode(errors="replace").lower():
        return
    print("[..] SEP non chargé — montage s1 ro + seputil --load (procédure ensure_sep du flow)")
    if "/mnt1" not in sh("/sbin/mount", check=False).decode(errors="replace"):
        sh('/sbin/mount | grep -q "disk0s1s1 on /mnt1" || '
           '/sbin/mount_apfs -o ro /dev/disk0s1s1 /mnt1')
    firm = "/mnt1/usr/standalone/firmware/sep-firmware.img4"
    if sh(f'test -s "{firm}" && echo yes', check=False).strip() != b"yes":
        raise SystemExit(f"PAS de firmware SEP sur s1 ({firm}) — ABORT, rien écrit. "
                         "Power-cycle + re-ramdisk.")
    sh(f'/usr/libexec/seputil --load "{firm}"', check=False)
    seputil_ping(sh)


def main():
    ip = subprocess.Popen([IPROXY, f"{PORT}:22"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        sh = Sh()
        ok = False
        for _ in range(3):                       # borné : 3 essais × 2 s max
            time.sleep(2)
            if subprocess.run(SSH_BASE + ["true"], capture_output=True,
                              timeout=15).returncode == 0:
                ok = True
                break
        if not ok:
            raise SystemExit("SSH ramdisk injoignable sur 2224 — ramdisk vivant ? ABORT.")
        print("[OK] SSH ramdisk connecté (port 2224)")

        ensure_sep(sh)

        # ---- Table AVANT + gate de sécurité ----
        from core.apfs import Apfs
        ctx = Ctx()
        apfs = Apfs(ctx)
        print("\n===== VOLUMES AVANT (parseur du flow, blocs bruts) =====")
        before = apfs.volumes()
        names = {}
        for idx, paddr, sb in before:
            line = apfs.describe(idx, paddr, sb)
            print("  " + line)
            names[idx] = sb[0x2C0:0x2C0 + 256].split(b"\0")[0].decode(errors="replace")

        if 1 not in names or 2 not in names or 3 not in names:
            raise SystemExit("ANOMALIE : s1/s2/s3 (stock) absents du conteneur — ABORT, rien écrit.")
        if 4 not in names or 6 not in names:
            print("[INFO] s4/s6 déjà absents — rien à supprimer, Phase 2 idempotente.")
            return
        for idx in (4, 6):
            n = names[idx]
            if n.strip() in ("System", "Data") or "16-1" in n or n == "":
                raise SystemExit(f"ANOMALIE : s{idx} porte le nom « {n} » (stock ou 16-1 ?) — "
                                 "ABORT, rien écrit. Vérifie la table ci-dessus.")

        # ---- Suppression s4 puis s6 (procédure delete_slice exacte) ----
        for idx in (4, 6):
            sb = next(v[2] for v in before if v[0] == idx)
            if apfs.enc_state(sb) == "encrypted":
                seputil_ping(sh)                      # requis : deletefs silencieux sinon
            text = sh("/sbin/mount", check=False).decode(errors="replace")
            prefix = f"/dev/disk0s1s{idx} on "
            mnts = [ln.split(" on ", 1)[1].split(" (", 1)[0]
                    for ln in text.splitlines() if ln.startswith(prefix)]
            for m in mnts:
                print(f"[..] démontage s{idx} : {m}")
                sh.umount(m)
            out = sh(f"{DELETE_TOOL} /dev/disk0s1s{idx} 2>&1", check=False).decode(errors="replace")
            if "Successfully deleted" not in out:
                raise SystemExit(f"apfs_deletefs a échoué sur s{idx} : {out.strip()[:300]}")
            still = [v for v in Apfs(Ctx()).volumes() if v[0] == idx]
            if still:
                raise SystemExit(f"s{idx} TOUJOURS dans le conteneur — ABORT.")
            print(f"[OK] s{idx} supprimé ({names[idx]})")

        # ---- Table APRÈS ----
        print("\n===== VOLUMES APRÈS =====")
        apfs2 = Apfs(Ctx())
        for idx, paddr, sb in apfs2.volumes():
            print("  " + apfs2.describe(idx, paddr, sb))
        dev = sh("ls /dev/disk0s1s*", check=False).decode(errors="replace")
        print("\n===== /dev/disk0s1s* =====\n  " + dev.replace("\n", "  "))

        print("\n[PHASE 2 TERMINÉE] s4/s6 (13.7) supprimés ; s1/s2/s3 intacts ; "
              "s5 (orpheline) ignorée. Prêt pour Phase 3 (identify + all --system 16-1).")
    finally:
        ip.terminate()
        try:
            ip.wait(timeout=5)
        except subprocess.TimeoutExpired:
            ip.kill()
        print("[..] iproxy arrêté (aucun processus laissé)")


if __name__ == "__main__":
    main()
