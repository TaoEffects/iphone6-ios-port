#!/usr/bin/env python3
"""boot volumes 18.6 (22M84) — sites du fstab APFS / sélection de volume.

Dérivation dt.xnu22 → xnu24 (boot_volumes.py 16.6 = APFS 2142.140.9 sur base
__TEXT_EXEC 0xfffffff006b2e000 ; hook fstab +0x8EEC4, adrp vol.fs_role
+0x8EEA0, get_property +0x296AC, erreur +0x8ED9C, fstab +0x8E978/0x6FC).

22M84 (vérifié byte-exact, voir verify()) :
  * kext APFS : stub mach-o @0x5b0c200, __TEXT @0x5b0c200/0x485fb,
    __TEXT_EXEC @0x6a8f000/0x1297cc, __DATA_CONST @0x6f9f7c0, __DATA @0x7bae140 ;
  * recherche du rôle fstab (l'unique adrp+add vers "vol.fs_role" du kernel) :
      +0xA6F80  add x2, sp, #0x36          (buffer rôle, 16.6 : +0x56)
      +0xA6F84  mov x0, x27                (nœud DT, 16.6 : x25)
      +0xA6F88  adrp x1 + add -> "vol.fs_role" (string @0x5b1c369)
      +0xA6F90  mov w3, #2
      +0xA6F94  bl  get_property (+0x41D4C = 0x6ad0d4c)
      +0xA6F98  cbnz w0 -> erreur (+0xA6E98 = 0x6b35e98)
      +0xA6F9C  ldrh w27, [sp, #0x36]
      +0xA6FA0  str w27, [x28, #0xe8]      (entrée fstab directe dans x28 ;
                16.6 faisait madd x8,x26,0xec,x22 — la constante d'entrée 0xec
                a disparu de ce site, mais le champ fs_spec reste à +0xe8)
      +0xA6FA4  mov x0, x22               (début du chemin snprintf, 16.6 : hook)
  * strings BSD inchangées : "rd", "rootdev", "root-matching",
    "rooting via boot-uuid from" — la sélection rd= du kernel 24 est la même.

Deltas attendus pour le patch M2 (boot_volumes_18) :
  * rôle/fstab : mêmes primitives (get_property vol.fs_role puis fs_spec
    à +0xe8), registres x25→x27 (DT) et buffer [sp,#0x56]→[sp,#0x36] ;
    l'entrée fstab n'est plus recalculée par madd à ce site (pointeur x28) ;
  * le hook 16.6 détournait l'adrp «vol.fs_role» vers «vol.fs_spec» (PROPERTY)
    et branchait vers un cave qui force System→1 / Data→64 ; en 18.6 le même
    détournement se fait à +0xA6F88 (remplacer adrp+add) avec le branchement
    d'erreur recalé sur +0xA6F98 → cave ;
  * les hachages de région 16.6 (PROFILES sha256 fstab/get_property/role_lookup)
    doivent être re-mesurés sur les fenêtres 22M84.

Auto-test : python3 boot_volumes_18_sites.py <kernel.22M84.j42d.raw>
"""
import struct
import sys

K = 0xFFFFFFF000000000

APFS_TEXT = 0x6A8F000            # __TEXT_EXEC du kext APFS 22M84
APFS_STUB = 0x5B0C200            # header mach-o du kext (dans __PRELINK_TEXT)
VOL_FS_ROLE = 0x5B1C369          # string "vol.fs_role\0"

ROLE_ADRP = 0xA6F88              # adrp x1 + add -> vol.fs_role
GET_PROPERTY = 0x41D4C           # bl target
ERROR_TARGET = 0xA6E98           # cbnz w0 target
FS_SPEC_STORE = 0xA6FA0          # str w27,[x28,#0xe8]
BUFFER_SP = 0x36                  # [sp,#0x36] (16.6 : 0x56)

WORDS = {                        # adresses relatives -> mots attendus
    0xA6F80: 0x9100DBE2,         # add x2, sp, #0x36
    0xA6F84: 0xAA1B03E0,         # mov x0, x27
    0xA6F90: 0x52800043,         # mov w3, #2
    0xA6F94: 0x97FE6B6E,         # bl get_property
    0xA6F98: 0x35FFF800,         # cbnz w0, error
    0xA6F9C: 0x79406FFB,         # ldrh w27, [sp, #0x36]
    0xA6FA0: 0xB900EB9B,         # str w27, [x28, #0xe8]
    0xA6FA4: 0xAA1603E0,         # mov x0, x22
}
STRINGS = [b"rd\x00rootdev\x00", b"root-matching\x00",
           b"rooting via boot-uuid from", b"vol.fs_role\x00",
           b"com.apple.filesystems.apfs"]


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


def verify(path):
    k = RawKernel(path)
    res = {}

    def check(name, ok, detail=""):
        res[name] = (bool(ok), detail)

    # 1. header mach-o du kext APFS (stub __PRELINK_TEXT)
    check("apfs.stub", k.word(APFS_STUB) == 0xFEEDFACF, f"@{APFS_STUB:#x}")
    # 2. fenêtre __TEXT_EXEC APFS contient le site
    check("apfs.text_exec", 0x6A8F000 <= APFS_TEXT < 0x6A8F000 + 0x1297CC,
          f"__TEXT_EXEC @0x6a8f000/0x1297cc")
    # 3. l'adrp+add vers vol.fs_role
    rd = k.word(APFS_TEXT + ROLE_ADRP) & 0x1F
    want = adrp_add_for(APFS_TEXT + ROLE_ADRP, rd, VOL_FS_ROLE)
    check("role.adrp_add", (k.word(APFS_TEXT + ROLE_ADRP), k.word(APFS_TEXT + ROLE_ADRP + 4)) == want,
          f"x{rd} -> {VOL_FS_ROLE:#x}")
    # 4. les mots de la séquence
    for off, word in WORDS.items():
        check(f"seq.{off:#x}", k.word(APFS_TEXT + off) == word, f"{k.word(APFS_TEXT+off):#010x}")
    # 5. bl target
    w = k.word(APFS_TEXT + 0xA6F94)
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    check("bl.get_property", APFS_TEXT + 0xA6F94 + imm * 4 == APFS_TEXT + GET_PROPERTY,
          f"-> {APFS_TEXT + GET_PROPERTY:#x}")
    # 6. strings
    for s in STRINGS:
        check(f"str.{s[:12].decode(errors='replace').rstrip(chr(0))}",
              k.data.find(s) >= 0, f"{len(s)} octets")
    return res


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <kernel.22M84.j42d.raw>")
    res = verify(sys.argv[1])
    ok = sum(1 for v, _ in res.values() if v)
    for name, (good, detail) in res.items():
        print(f"{'OK  ' if good else 'FAIL'} {name:26s} {detail}")
    print(f"\n{ok}/{len(res)} checks OK")
    sys.exit(0 if ok == len(res) else 1)
