#!/usr/bin/env python3
"""Chirurgie s5 : retirer l'entrée de la DataB orpheline du NXSB, puis recréer
une DataB chiffrée contre le BAG1 actuel (SEP vivant dans le ramdisk en cours).

Contexte : s5 a été créée (run 1) avec sa clé volumique enveloppée dans le BAG1
d'avant l'« Effacer contenu et réglages » d'iOS 12. Le BAG1 a été régénéré →
la clé de s5 est orpheline → mount EPERM à vie (prouvé : s2 monte en protect
avec le même keystore, s5 refuse). s5 est vide (le finish n'a jamais dépassé
le mount). s4/SystemB est intact et non concerné.

Écritures flash effectuées :
  1. un seul bloc de 4096 octets = le NXSB le plus récent, dont SEULEMENT
     8 octets changent (oid s5 -> 0) + 8 octets de checksum Fletcher-64.
  2. newfs_apfs -A -P -v DataB /dev/disk0s1 (outil Apple, écriture conteneur
     standard — la même commande que le flow officiel au run 1).

Garanties : backup du bloc original + undo.json ; assertions avant chaque
écriture ; readback vérifié ; l'APSB orphelin n'est PAS touché (réinsérer
l'oid restaure l'état exact d'avant). Pire cas réaliste d'une écriture
interrompue : retour à l'état actuel (les checkpoints NXSB plus anciens
restent intacts et sont seuls à référencer s5).
"""
import json
import os
import struct
import subprocess
import sys
import time

REPO = os.path.expanduser("~/Documents/iphone6-chantier/repos/n61-patcher")
sys.path.insert(0, REPO)
from core.apfs import (Apfs, BS, RDEV, NAME_OFF, ROLE_OFF, FS_FLAGS_OFF,
                       APFS_FS_UNENCRYPTED, ALLOC_COUNT_OFF)

STAMP = time.strftime("%Y%m%d-%H%M%S")
BK = os.path.expanduser(f"~/Documents/iphone6-chantier/notes/nxsb-backup-{STAMP}")
os.makedirs(BK, exist_ok=True)

SSH = [f"{REPO}/tools/SSHRD_Script/Darwin/sshpass", "-p", "alpine", "ssh",
       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
       "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15",
       "-p", "2224", "root@localhost"]


def die(msg):
    print(f"FATAL: {msg}")
    sys.exit(1)


def sh(cmd, data=None, check=True, timeout=300):
    r = subprocess.run(SSH + [cmd], input=data, capture_output=True, timeout=timeout)
    if check and r.returncode != 0:
        die(f"remote failed({r.returncode}): {cmd}\n{(r.stderr or b'').decode(errors='replace')}")
    return r.stdout or b""


def read_block(n):
    b = sh(f"dd if={RDEV} bs={BS} skip={n} count=1 2>/dev/null")
    if len(b) != BS:
        die(f"block {n}: read {len(b)} bytes, expected {BS}")
    return b


def write_block(n, data):
    if len(data) != BS:
        die(f"write_block: {len(data)} bytes")
    r = subprocess.run(SSH + [f"dd of={RDEV} bs={BS} seek={n} count=1 conv=notrunc && sync"],
                       input=data, capture_output=True, timeout=120)
    if r.returncode != 0:
        die(f"write block {n} failed({r.returncode}): "
            f"{(r.stderr or b'').decode(errors='replace')}")


def fletcher(block):
    return Apfs.fletcher64(block)


def checksum_ok(block):
    return struct.unpack_from("<Q", block, 0)[0] == fletcher(block)


def with_checksum(block):
    b = bytearray(block)
    struct.pack_into("<Q", b, 0, fletcher(b))
    return bytes(b)


def latest_nxsb():
    """(paddr, bloc) du NXSB valide le plus récent (xid max)."""
    blk0 = read_block(0)
    if blk0[32:36] != b"NXSB":
        die("block 0 is not an NXSB")
    xp_blocks = struct.unpack_from("<I", blk0, 0x68)[0] & 0x7FFFFFFF
    xp_base = struct.unpack_from("<Q", blk0, 0x70)[0]
    best = (0, blk0)
    for i in range(xp_blocks):
        b = read_block(xp_base + i)
        if b[32:36] == b"NXSB" and checksum_ok(b):
            if struct.unpack_from("<Q", b, 16)[0] > struct.unpack_from("<Q", best[1], 16)[0]:
                best = (xp_base + i, b)
    if not checksum_ok(best[1]):
        die("latest NXSB has an invalid checksum")
    return best


def vol_name(sb):
    return sb[NAME_OFF:NAME_OFF + 256].split(b"\0", 1)[0].decode(errors="replace")


def vol_role(sb):
    return struct.unpack_from("<H", sb, ROLE_OFF)[0]


def vol_enc(sb):
    flags = struct.unpack_from("<Q", sb, FS_FLAGS_OFF)[0]
    return "UNENCRYPTED" if flags & APFS_FS_UNENCRYPTED else "encrypted"


def enumerate_from(nx):
    """[(idx, paddr, sb)] — logique copiée de core/apfs.py volumes()."""
    omap_oid = struct.unpack_from("<Q", nx, 0xA0)[0]
    max_fs = struct.unpack_from("<I", nx, 0xB4)[0]
    fs_oids = [o for o in struct.unpack_from(f"<{max_fs}Q", nx, 0xB8) if o]
    om = read_block(omap_oid)
    tree = read_block(struct.unpack_from("<Q", om, 0x30)[0])
    flags, level, nkeys = struct.unpack_from("<HHI", tree, 32)
    if level != 0:
        die("omap has multiple leaves")
    toff, tlen = struct.unpack_from("<HH", tree, 40)
    keystart = 56 + toff + tlen
    valend = BS - (40 if flags & 1 else 0)
    m = {}
    for i in range(nkeys):
        ko, vo = struct.unpack_from("<HH", tree, 56 + toff + i * 4)
        oid, xid = struct.unpack_from("<QQ", tree, keystart + ko)
        _, _, paddr = struct.unpack_from("<IIQ", tree, valend - vo)
        if oid not in m or xid > m[oid][0]:
            m[oid] = (xid, paddr)
    out = []
    for idx, oid in enumerate(fs_oids, 1):
        paddr = m[oid][1]
        sb = read_block(paddr)
        if sb[32:36] != b"APSB":
            die(f"s{idx}: block {paddr} is not an APSB")
        out.append((idx, paddr, sb))
    return out


def show(vols, title):
    print(f"--- {title} ---")
    for idx, paddr, sb in vols:
        print(f"  s{idx}: {vol_name(sb)!r:20} role=0x{vol_role(sb):x} "
              f"{vol_enc(sb):12} alloc={struct.unpack_from('<Q', sb, ALLOC_COUNT_OFF)[0]} "
              f"paddr={paddr} cksum={'OK' if checksum_ok(sb) else 'BAD'}")
    print()
    sys.stdout.flush()


# ============================ 0. préparation ============================
print("[0] démontage de tout (les écritures brutes exigent un conteneur au repos)…")
for m in ("/mnt2", "/mnt6", "/mnt1"):
    sh(f"/sbin/umount {m}", check=False)
print(sh("/sbin/mount").decode())

# ============================ 1. NXSB le plus récent ============================
paddr_nx, nx = latest_nxsb()
xid = struct.unpack_from("<Q", nx, 16)[0]
print(f"[1] NXSB le plus récent : bloc {paddr_nx}, xid {xid}")

# ============================ 2. état attendu ============================
vols = enumerate_from(nx)
show(vols, "AVANT")
if [v[0] for v in vols] != [1, 2, 3, 4, 5]:
    die(f"layout attendu s1..s5, obtenu {[v[0] for v in vols]}")
names = [vol_name(v[2]) for v in vols]
if names[4] != "DataB":
    die(f"s5 = {names[4]!r}, attendu 'DataB'")

max_fs = struct.unpack_from("<I", nx, 0xB4)[0]
raw = list(struct.unpack_from(f"<{max_fs}Q", nx, 0xB8))
if any(o == 0 for o in raw[:5]) or any(o != 0 for o in raw[5:]):
    die(f"slots inattendus : {[hex(o) for o in raw[:8]]}… (trous interdits pour ce script)")
oid_s5 = raw[4]
print(f"[2] oid s5 = {oid_s5:#x} (slot 4, 0-based)")

# ============================ 3. backup ============================
with open(os.path.join(BK, f"nxsb-block-{paddr_nx}.bin"), "wb") as f:
    f.write(nx)
undo = {
    "nxsb_paddr": paddr_nx, "nxsb_xid": xid,
    "slot_zero_based": 4, "offset_in_block": 0xB8 + 4 * 8,
    "removed_oid": oid_s5,
    "removed_oid_bytes_hex": struct.pack("<Q", oid_s5).hex(),
    "note": "Pour annuler : réécrire les removed_oid_bytes_hex à offset_in_block "
            "dans le bloc nxsb_paddr, recalculer le checksum Fletcher-64 sur "
            "block[8:] et l'écrire à l'offset 0, puis écrire le bloc.",
}
with open(os.path.join(BK, "undo.json"), "w") as f:
    json.dump(undo, f, indent=2)
print(f"[3] backup : {BK}")

# ============================ 4. l'écriture ============================
new = bytearray(nx)
struct.pack_into("<Q", new, 0xB8 + 4 * 8, 0)
new = with_checksum(bytes(new))
diffs = [i for i, (a, b) in enumerate(zip(nx, new)) if a != b]
oid_off = 0xB8 + 4 * 8
allowed = set(range(0, 8)) | set(range(oid_off, oid_off + 8))
bad = [i for i in diffs if i not in allowed]
print(f"[4] écriture du bloc {paddr_nx} : octets modifiés {diffs}")
if bad or not diffs:
    die(f"différences hors des zones attendues (checksum 0-7, oid {oid_off:#x}-{oid_off+7:#x}) : {bad}")
write_block(paddr_nx, new)
rb = read_block(paddr_nx)
if rb != new:
    die("READBACK != attendu — restaurer le backup manuellement")
print("[4] readback OK")

# ============================ 5. vérif post-édition ============================
paddr2, nx2 = latest_nxsb()
if nx2 != new:
    die("le NXSB le plus récent n'est pas le bloc édité ?!")
vols2 = enumerate_from(nx2)
show(vols2, "APRÈS RETRAIT s5")
if [v[0] for v in vols2] != [1, 2, 3, 4]:
    die(f"attendu s1..s4 après retrait, obtenu {[v[0] for v in vols2]}")

# ============================ 6. nouvelle DataB ============================
print("[6] newfs_apfs -A -P -v DataB /dev/disk0s1 (SEP vivant)…")
sys.stdout.flush()
sh("/sbin/newfs_apfs -A -P -v DataB /dev/disk0s1", timeout=300)

# ============================ 7. vérif finale ============================
paddr3, nx3 = latest_nxsb()
vols3 = enumerate_from(nx3)
show(vols3, "APRÈS NEWFS")
indices = [v[0] for v in vols3]
names3 = [vol_name(v[2]) for v in vols3]
if indices != [1, 2, 3, 4, 5] or names3[4] != "DataB":
    die(f"layout inattendu après newfs : {list(zip(indices, names3))} — STOP, rien d'autre n'est écrit")
enc = vol_enc(vols3[4][2])
if enc != "encrypted":
    die(f"la nouvelle s5 est {enc} — le -P n'a pas pris ; ne pas continuer")
slices = sh("ls /dev/disk0s1s*").decode().split()
print(f"[7] slices vues par le noyau : {slices}")
if slices != [f"/dev/disk0s1s{i}" for i in range(1, 6)]:
    print("ATTENTION : la vue noyau diffère des métadonnées — un reboot de "
          "ramdisk sera peut-être nécessaire avant patch-rootfs")

# ============================ 8. LE test du mount ============================
print("[8] test : mount_apfs -o protect /dev/disk0s1s5 /mnt7 …")
sys.stdout.flush()
out = sh("/sbin/mount_apfs -o protect /dev/disk0s1s5 /mnt7 2>&1; "
         "/sbin/mount | grep 'disk0s1s5 on /mnt7' || true", check=False)
print(out.decode(errors="replace"))
mounted = b"disk0s1s5 on /mnt7" in out
if mounted:
    print("★ S5 MONTE — la nouvelle DataB est vivante contre le BAG1 actuel.")
    print(sh("ls -la /mnt7").decode())
    sh("/sbin/umount /mnt7")
    print("Next : sudo .venv/bin/python n56patcher.py patch-rootfs --target n61-ios13 --workdir build/n61-current")
else:
    print("✗ mount s5 échoue encore — cache noyau probablement périmé ; "
          "rebooter le ramdisk puis retester AVANT patch-rootfs.")
print(f"BACKUP : {BK}")
