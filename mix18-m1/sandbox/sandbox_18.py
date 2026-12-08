#!/usr/bin/env python3
"""Contrat sandbox Darwin 24 — collections builtin + profile platform pour le mix 18.

Deux kernels :
  * j42d 22M84  (tvOS 18.6)   — la CIBLE (le kernel qu'on patchera en M2)
  * ipad7c 22H390 (iPadOS 18.7.12, A10/J171) — le DONNEUR (userspace du mix)

Objets localisés (méthode : refs adrp+add vers blobs binaires dans la région
const du kext Sandbox, ancrées sur les strings ops 'file-read-data' ; calibration
exacte sur 16.6 20M73 où builtin=0x59f8670/0xa528c, second=0x5a9d900/0x25fa1,
platform=0x59df730/0x188d9) :

  j42d 22M84 :
    builtin B   @ 0x589ce80  taille 0x84359   charge @0x653b2f4 (x2) + w3 movz/movk
    builtin A   @ 0x5813fd0  taille 0x888e6   charge @0x653b6fc (x2) + w3 movz/movk
    platform    @ 0x57f1fa0  taille 0x22029   init  @0x653b734 (x8) + w9 movz/movk
      struct config @0x6e99000 ; q0 data @0x57f1db0 ; [x0+0x30]=0x13bf0 ; ops 0x26
    (Sandbox kext mach-o header @ 0x57f1780 ; table ids ops @ 0x589c8b8)
  ipad7c 22H390 :
    builtin B   @ 0x5760db0  taille 0xe7671   charge @0x6a410bc (x2) + w3 movz/movk
    builtin A   @ 0x56af270  taille 0xb1576   charge @0x6a414d0 (x2) + w3 movz/movk
    platform    @ 0x568c5b0  taille 0x22cb9   init  @0x6a41508 (x8) + w9 movz/movk
      struct config @0x6f8a9a0 ; q0 data @0x568c3b0 ; [x0+0x30]=0x13e40 ; ops 0x2e

Greffe M2 (méthode sandbox_collection.py 16.6, mécanisme identique) :
  1. recopier le blob ipad7c à un emplacement libre du kernel j42d (cave),
  2. réécrire l'adrp+add x2 du load j42d vers la nouvelle adresse,
  3. réécrire le movz/movk w3 (taille) avec la taille ipad7c,
  4. pour platform : idem + ajuster les paramètres du struct (q0, [x0+0x30],
     compteur ops) aux valeurs ipad7c.
Les load calls Darwin 24 prennent 5 args : x0=config, x1=nom (string), x2=blob,
w3=taille, x4=callback — même signature des deux côtés, seuls les adresses changent.

Auto-test : python3 sandbox_18.py <kernel> (j42d|ipad7c selon --kernel).
"""
import struct
import sys
from pathlib import Path

K = 0xFFFFFFF000000000

# blob, taille, (adrp,add) du load, (movz,movk) de la taille, en-tête 16 octets
J42D = dict(
    builtin_b=(0x589CE80, 0x84359, 0x653B304, 0x653B314,
               bytes.fromhex("00800b48c00300000000ec0100000000")),
    builtin_a=(0x5813FD0, 0x888E6, 0x653B70C, 0x653B71C,
               bytes.fromhex("00803078c014061b2000d20046000700")),
    platform=(0x57F1FA0, 0x22029, 0x653B734, 0x653B73C,
              bytes.fromhex("00004927c00700000000000004000000")),
    platform_struct=0x6E99000, platform_q0=0x57F1DB0,
    platform_30=0x13BF0, platform_ops=0x26,
    platform_ops_at=0x653B748, platform_30_at=0x653B75C,
    platform_q0v0=0x26, platform_q0v1=0x1A8,
)
IPAD7C = dict(
    builtin_b=(0x5760DB0, 0xE7671, 0x6A410C4, 0x6A410D4,
               bytes.fromhex("0080e78ac003000000006b0300000000")),
    builtin_a=(0x56AF270, 0xB1576, 0x6A414E0, 0x6A414F0,
               bytes.fromhex("00806e9fc018081d21001a01f7000c00")),
    platform=(0x568C5B0, 0x22CB9, 0x6A41508, 0x6A41510,
              bytes.fromhex("00009227c00700000000000008000000")),
    platform_struct=0x6F8A9A0, platform_q0=0x568C3B0,
    platform_30=0x13E40, platform_ops=0x2E,
    platform_ops_at=0x6A4151C, platform_30_at=0x6A41530,
    platform_q0v0=0x2E, platform_q0v1=0x1B0,
)


class RawKernel:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        self.secs = []
        n = struct.unpack_from("<I", self.data, 16)[0]
        p = 32
        for _ in range(n):
            cmd, length = struct.unpack_from("<II", self.data, p)
            if cmd == 0x19:
                seg = self.data[p+8:p+24].rstrip(b"\0").decode()
                nsects = struct.unpack_from("<I", self.data, p + 64)[0]
                q = p + 72
                for _ in range(nsects):
                    sect = self.data[q:q+16].rstrip(b"\0").decode()
                    svm, ssize = struct.unpack_from("<QQ", self.data, q + 32)
                    sfo = struct.unpack_from("<I", self.data, q + 48)[0]
                    self.secs.append((seg, sect, svm, ssize, sfo))
                    q += 80
            p += length

    def off(self, va):
        for seg, sect, svm, ssize, sfo in self.secs:
            if svm - K <= va < svm - K + ssize:
                return sfo + va - (svm - K)
        raise ValueError(hex(va))

    def read(self, va, size):
        return self.data[self.off(va):self.off(va) + size]

    def word(self, va):
        return struct.unpack_from("<I", self.data, self.off(va))[0]


def adrp_add_for(pc, rd, target):
    pages = (((target & ~0xFFF) - (pc & ~0xFFF)) >> 12) & 0x1FFFFF
    return (0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5) | rd,
            0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd)


def movz_movk_for(rd, size):
    return (0x52800000 | ((size & 0xFFFF) << 5) | rd,
            0x72A00000 | ((size >> 16) << 5) | rd)


def verify(kpath, side):
    spec = J42D if side == "j42d" else IPAD7C
    k = RawKernel(kpath)
    res = {}

    def check(name, ok, detail=""):
        res[name] = (bool(ok), detail)

    for what in ("builtin_b", "builtin_a", "platform"):
        blob, size, adrp, movz, head = spec[what]
        rd = k.word(adrp) & 0x1F
        want = adrp_add_for(adrp, rd, blob)
        check(f"{what}.adrp_add", (k.word(adrp), k.word(adrp + 4)) == want,
              f"{adrp:#x} x{rd} -> {blob:#x}")
        rds = k.word(movz) & 0x1F
        want = movz_movk_for(rds, size)
        check(f"{what}.size", (k.word(movz), k.word(movz + 4)) == want,
              f"{movz:#x} w{rds} = {size:#x}")
        got = k.read(blob, 16)
        check(f"{what}.header", got == head, got.hex())
    # platform : paramètres d'init (mov w9,[x0+0x30] ; mov w8,ops)
    ops_mov = spec["platform_ops_at"]
    ops_want = 0x52800000 | (spec["platform_ops"] << 5) | 8      # mov w8,#ops
    check("platform.ops", k.word(ops_mov) == ops_want,
          f"{ops_mov:#x} mov w8,#{spec['platform_ops']}")
    p30_mov = spec["platform_30_at"]
    a, b = movz_movk_for(9, spec["platform_30"])
    check("platform.param30", (k.word(p30_mov), k.word(p30_mov + 4)) == (a, b),
          f"{p30_mov:#x} w9 = {spec['platform_30']:#x}")
    q0 = k.read(spec["platform_q0"], 16)
    check("platform.q0", q0[:8] == struct.pack("<QQ", spec["platform_q0v0"],
                                              spec["platform_q0v1"])[0:8],
          q0.hex())
    return res


def extract(kpath, side, outdir):
    spec = J42D if side == "j42d" else IPAD7C
    k = RawKernel(kpath)
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    for what in ("builtin_b", "builtin_a", "platform"):
        blob, size, _, _, _ = spec[what]
        data = k.read(blob, size)
        path = out / f"{side}.{what}.bin"
        path.write_bytes(data)
        print(f"  {path.name}: {size} octets @ {blob:#x}")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("verify", "extract"):
        raise SystemExit(f"usage: {sys.argv[0]} verify|extract <kernel> [--side j42d|ipad7c] [--out dir]")
    side = "j42d"
    out = "."
    args = sys.argv[2:]
    kpath = args[0]
    if "--side" in args:
        side = args[args.index("--side") + 1]
    if "--out" in args:
        out = args[args.index("--out") + 1]
    if sys.argv[1] == "extract":
        extract(kpath, side, out)
    else:
        res = verify(kpath, side)
        ok = sum(1 for v, _ in res.values() if v)
        for name, (good, detail) in res.items():
            print(f"{'OK  ' if good else 'FAIL'} {name:22s} {detail}")
        print(f"\n{ok}/{len(res)} checks OK [{side}]")
        sys.exit(0 if ok == len(res) else 1)
