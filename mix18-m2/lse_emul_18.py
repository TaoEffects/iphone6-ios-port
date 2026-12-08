#!/usr/bin/env python3
"""lse_emul_18 — émulation EL0 LSE pour 22M84 (port de lse_emul.py 16.6).

Hook la branche EL0 de handle_uncategorized (cmp w8,w20 @0x7302020) vers la
cave lse_emul_18.S ; déplace la table copyio (10 entrées natives + 1 LL/SC)
en cave et repointe les 5 refs adrp+add (le panic-path 0x71889c8 reste
non patché, miroir du 16.6). Contrat : contracts/lse_emul_18.py (M1 16/16).
"""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util  # noqa: E402
import k18  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "lse_contract_18", Path(__file__).resolve().parents[1] / "contracts" / "lse_emul_18.py")
C = importlib.util.module_from_spec(_spec)  # contrat M1 (lecture seule)
_spec.loader.exec_module(C)

S = 0xFFFFFFF000000000


def adrp_add_for(pc, rd, target):
    pages = (((target & ~0xFFF) - (pc & ~0xFFF)) >> 12) & 0x1FFFFF
    return (0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5) | rd,
            0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd)


def verify_stock(kernel):
    if kernel.word(C.HOOK | S) != C.HOOK_WORD:
        raise ValueError("handle_uncategorized EL0 hook word changed")
    if kernel.word(C.BACK | S) != C.BACK_WORD:
        raise ValueError("BACK word changed")
    if kernel.word(C.DONE | S) != C.DONE_WORD:
        raise ValueError("DONE word changed")
    for pc, kind in C.REFS:
        rd = kernel.word(pc | S) & 0x1F
        want = adrp_add_for(pc, rd, (C.TABLE if kind == "base" else C.TABLE_END) | S)
        got = (kernel.word(pc | S), kernel.word((pc + 4) | S))
        if got != want:
            raise ValueError(f"copyio ref changed @ {pc:#x}: {got} != {want}")
    # panic-ref documenté non patché
    got = (kernel.word(C.PANIC_REF | S), kernel.word((C.PANIC_REF + 4) | S))
    if got != adrp_add_for(C.PANIC_REF, 0, C.TABLE_END | S):
        raise ValueError("panic ref drifted")
    return True


def adapt(kernel, work, claims=None):
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    claims = list(claims or [])
    verify_stock(kernel)
    code, labels = k18.assemble(Path(__file__).with_suffix(".S"),
                                work / "lse_emul_18.o")
    labels = {k.lstrip("_"): v for k, v in labels.items() if not k.startswith("$")}
    code = bytearray(code)
    from sep_endpoint_18 import allocate
    base = allocate(kernel, len(code), claims)
    for label, target in (("lse_done", C.DONE), ("lse_back", C.BACK)):
        at = labels[label]
        if struct.unpack_from("<I", code, at)[0] != 0xD503201F:
            raise ValueError(label)
        struct.pack_into("<I", code, at, k18.branch(base + at, target | S))
    # ---- nouvelle table copyio : offsets relatifs à la base de table
    # (maths en unslid : base est full-VA, C.TABLE unslid)
    new_table = (base - S) + labels["lse_table"]
    old = kernel.read(C.TABLE | S, C.ENTRIES * 0x18)
    rows = []
    for i in range(C.ENTRIES):
        s, e, r = struct.unpack_from("<3q", old, i * 0x18)
        rows.append(tuple((C.TABLE + v) - new_table for v in (s, e, r)))
    rows.append(tuple(((base - S) + labels[n]) - new_table
                      for n in ("lse_ll_start", "lse_ll_end", "lse_recover")))
    for i, row in enumerate(rows):
        struct.pack_into("<3q", code, labels["lse_table"] + i * 0x18, *row)
    new_end = new_table + len(rows) * 0x18
    # ---- écriture cave + repoint refs + hook
    kernel.write(base | S, bytes(code))
    for pc, kind in C.REFS:
        rd = kernel.word(pc | S) & 0x1F
        target = (new_table if kind == "base" else new_end)  # unslid
        adrp, add = adrp_add_for(pc, rd, target)
        kernel.write(pc | S, struct.pack("<II", adrp, add))
    kernel.write(C.HOOK | S, struct.pack("<I", k18.branch(C.HOOK | S, base + labels["lse_entry"])))
    (work / "lse_emul_18.bin").write_bytes(code)
    return kernel, dict(
        cave=hex(base), size=len(code), table=hex(new_table), table_end=hex(new_end),
        entries=len(rows),
        ll=[hex(base + labels["lse_ll_start"]), hex(base + labels["lse_ll_end"])],
        hook=hex(C.HOOK), back=hex(C.BACK), done=hex(C.DONE),
        refs=[hex(pc) for pc, _ in C.REFS], panic_ref_unpatched=hex(C.PANIC_REF),
        cave_claim=[hex(base), hex(base + len(code))])


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel")
    ap.add_argument("work")
    args = ap.parse_args()
    k = k18.Kernel(args.kernel)
    _, report = adapt(k, args.work)
    print(json.dumps(report, indent=1))
