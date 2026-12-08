#!/usr/bin/env python3
"""boot_volumes_18 — sélection System/Data explicite APFS 22M84 (port de
boot_volumes.py 16.6, méthode identique, sites re-dérivés dt_xnu24/M2).

Le fstab APFS 22M84 lit le rôle INLINE (pas de role_lookup) :
  +0xA6F84 mov x0,x27 (nœud DT) ; +0xA6F88 adrp+add "vol.fs_role" ;
  +0xA6F94 bl get_property ; +0xA6F9C ldrh w27,[sp,#0x36] ; +0xA6FA0
  str w27,[x28,#0xe8] ; +0xA6FA4 mov x0,x22 (chemin snprintf).
Hook : +0xA6F9C (0x6b35f9c, ldrh — le nœud DT est vivant en x27, le rôle
pas encore chargé) remplacé par B cave. La cave réplique ldrh+str (le
chemin « autres rôles » continue en 0x6b35fa4 comme si de rien n'était),
sauve le nœud DT (x27→x25 — x25 est le registre de statut, réécrit
`mov w25,#0` @0x6b35f48 AVANT tout usage, vérifié), et pour System(1)/
Data(0x40) lit "vol.fs_spec" du nœud DT dans l'entrée fstab x28 (32 o),
puis x27=0 (prêt à relâcher x27 si non nul @0x6b35f34 — miroir 16.6
`mov x25,#0`) et saute ready 0x6b35ef0. Erreur get_property → error
0x6b35e98 (registres comme le 16.6 : la divergence x25 est couverte par
le `mov w25,#0` du ready et le cmp w25,#4 du bloc erreur).

Fenêtres de garde sha256 re-mesurées sur 22M84 (le 16.6 ne s'applique pas,
fstab recompilé). Cave dans le padding __TEXT_EXEC DU NOYAU (pas du kext),
non-réclamé, tout-zéro — le 16.6 fait pareil.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import k18  # noqa: E402

S = 0xFFFFFFF000000000
APFS_TEXT = 0x6A8F000
HOOK = 0x6B35F9C               # ldrh w27,[sp,#0x36]
HOOK_WORD = 0x79406FFB
SNPRINTF = 0x6B35FA4           # autres rôles : chemin natif (mov x0,x22)
READY = 0x6B35EF0
ERROR = 0x6B35E98
GET_PROPERTY = 0x6AD0D4C
PROPERTY = b"vol.fs_spec\0"
CAVE_SIZE = 96

GUARDS = {
    "role_seq": (0x6B35F80, 0x2C, "a69b2e2031bd646290d015658dcab25459fd46861dc6f96965b70e8c2f254c90"),
    "get_property": (0x6AD0D4C, 0x40, "ba1a59616d7b87e951a3d6eca2d6598472995204597d7ddfcabadaae74992a4b"),
    "ready": (0x6B35EF0, 0x20, "4dcbd1d6325e878fdcf42d7cba114d085d1cb7057ab1698a524034f9606fdd1b"),
    "error": (0x6B35E98, 0x14, "e7dd592e089844458fe366dc1fb1e49995ed34751694dd685d83563aaae02187"),
    "snprintf": (0x6B35FA4, 0x10, "75d52c382b50338b47807da22e470c9f7fc392b9919614dfd09d1c4b5d1e50a6"),
}


def verify_before(kernel):
    if kernel.word(HOOK | S) != HOOK_WORD:
        raise ValueError("fstab hook word changed (déjà patché ?)")
    for name, (va, size, sha) in GUARDS.items():
        got = hashlib.sha256(kernel.read(va | S, size)).hexdigest()
        if got != sha:
            raise ValueError(f"guard {name} mismatch: {got}")
    return True


def cave_bounds(kernel):
    """Padding exécutable du __TEXT_EXEC DU NOYAU (après toutes ses sections)."""
    seg = next(s for s in kernel.segs if s["name"] == "__TEXT_EXEC")
    if not seg["fs"] or not seg["prot"] & 4:
        raise ValueError("no executable kernel __TEXT_EXEC")
    start = max((sc["addr"] + sc["size"]) for sc in seg["sections"])
    return start, seg["vm"] + seg["fs"]


def allocate_cave(kernel, claims):
    start, end = cave_bounds(kernel)
    span = kernel.read(start | S, end - start)
    i = 0
    while i < len(span) - CAVE_SIZE:
        if span[i:i + CAVE_SIZE] == bytes(CAVE_SIZE):
            a = (start + i + 15) & ~15
            if a + CAVE_SIZE <= end and \
               not any(a < hi and lo < a + CAVE_SIZE for lo, hi in claims):
                return a
            i += 16
        else:
            i += 1
    raise ValueError("no zero cave in kernel __TEXT_EXEC padding")


def cave_code(address):
    """17 instructions + PROPERTY à +72 ; b.eq relatifs, b/bl absolus."""
    def b_eq(at, target):
        return 0x54000000 | (((target - (address + at)) // 4) << 5)

    words = [
        0xAA1B03F9,                       # +0  mov x25, x27 (sauve nœud DT)
        0x79406FFB,                       # +4  ldrh w27,[sp,#0x36] (réplique)
        0xB900EB9B,                       # +8  str w27,[x28,#0xe8] (réplique)
        0x7100077F,                       # +12 cmp w27,#1 (System)
        b_eq(16, address + 32),           # +16 b.eq prep
        0x7101037F,                       # +20 cmp w27,#0x40 (Data)
        b_eq(24, address + 32),           # +24 b.eq prep
        k18.branch(address + 28, SNPRINTF | S),          # +28 autres rôles
        0xAA1903E0,                       # +32 mov x0, x25 (nœud DT)
        0x10000121,                       # +36 adr x1, +36 (PROPERTY @cave+0x48)
        0xAA1C03E2,                       # +40 mov x2, x28 (entrée fstab)
        0x52800403,                       # +44 mov w3, #32
        k18.branch(address + 48, GET_PROPERTY | S, link=True),  # +48 bl
        0x35000060,                       # +52 cbnz w0 → +64 (erreur)
        0xD280001B,                       # +56 mov x27, #0 (pas de release à ready)
        k18.branch(address + 60, READY | S),              # +60 b ready
        k18.branch(address + 64, ERROR | S),              # +64 b error
    ]
    assert len(words) == 17
    code = struct.pack("<17I", *words) + b"\0" * (72 - 68) + PROPERTY
    assert len(code) == 84, len(code)
    return code


def adapt(kernel, work, claims=None):
    work = Path(work)
    claims = [(int(lo, 16) if isinstance(lo, str) else lo, int(hi, 16) if isinstance(hi, str) else hi)
              for lo, hi in (claims or [])]
    verify_before(kernel)
    cave = allocate_cave(kernel, claims)
    code = cave_code(cave)
    before_hook = kernel.read(HOOK | S, 4)
    kernel.write(cave | S, code)
    kernel.write(HOOK | S, struct.pack("<I", k18.branch(HOOK | S, cave | S)))
    report = dict(
        cave=hex(cave), cave_size=CAVE_SIZE, code_size=len(code),
        hook=hex(HOOK), hook_before=before_hook.hex(),
        hook_after=kernel.read(HOOK | S, 4).hex(),
        get_property=hex(GET_PROPERTY), ready=hex(READY), error=hex(ERROR),
        snprintf=hex(SNPRINTF), property=PROPERTY.decode().rstrip("\0"),
        guards={n: hex(v) for n, (v, _, _) in GUARDS.items()},
        cave_claim=[hex(cave), hex(cave + CAVE_SIZE)])
    return kernel, report


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel")
    ap.add_argument("work")
    args = ap.parse_args()
    k = k18.Kernel(args.kernel)
    _, report = adapt(k, args.work)
    print(json.dumps(report, indent=1))
