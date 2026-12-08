#!/usr/bin/env python3
"""sks_rpc_18 — pont SKS moderne→v0 pour 22M84 (port de sks_rpc.py 16.6).

Hooks les 8 encodeurs modernes (contrat sks_contract_18.MODERN) vers les
wrappers de sks_rpc_18.S (une cave dans le padding __PLK_TEXT_EXEC).
Les corps v0 file_*/sks61 absents de 22M84 sont copiés du donor 19H422
(V0_DONOR), externes re-mappés par la table fixe EXTERNALS (8 cibles,
dérivées et vérifiées M2 — le donor_map 16 n'est PAS rejoué : les votes
« fragments » 18 sont spécifiques-caller, cf RAPPORT-M2).
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sks_contract_18 as C  # noqa: E402  (contrat M1, lecture seule)
import k18  # noqa: E402

S = 0xFFFFFFF000000000
DONOR = Path.home() / "Documents/iphone6-chantier/repos/refract/ipsw/cache/derived/ios15-19H422/j96/kernel.raw"
MASK = (1 << 64) - 1

# Table externe donor 19H422 -> 22M84 (dérivée M2, byte-vérifiée :
# getter 0x660c0f0 ≡ donor 0x65f7be0 ; free/panic/log par fragments 18
# 0x661ad58/0x661aff8/0x661afd4/0x661b104 + appels directs du v0 natif
# backup 0x6627eec ; canary/string/gate par adrp des corps natifs 18).
EXTERNALS = {
    0xFFFFFFF006F111A0: 0xFFFFFFF006EB2B10,   # canary global
    0xFFFFFFF00579D8C9: 0xFFFFFFF005960D1D,   # log fmt string
    0xFFFFFFF007A4A2C0: 0xFFFFFFF007B53460,   # debug gate
    0xFFFFFFF0065F86E8: 0xFFFFFFF00660C510,   # log helper
    0xFFFFFFF006612DE0: 0xFFFFFFF00662D37C,   # free 4 args
    0xFFFFFFF006612864: 0xFFFFFFF00662CDD0,   # free 2 args
    0xFFFFFFF006612BA0: 0xFFFFFFF00662D118,   # panic
    # 0x660e430 (req_init donor) -> cave req_init_local : géré à part
}
REQ_INIT_DONOR = 0xFFFFFFF00660E430
REQ_GETTER_18 = 0xFFFFFFF00660C0F0

MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
MD.detail = True


def relocate_body(data, va, new_va, mapping):
    """Réécrit les externes d'un corps donor déplacé de va->new_va.
    Linéaire (les corps donor consomment chaque adrp sous 2 instructions,
    vérifié). Retourne (bytes, nb_rewrites). Chaque réécriture est comptée
    et attendue dans la table — toute inconnue est une erreur."""
    ins = list(MD.disasm(bytes(data), va))
    out = bytearray(data)
    rewrites = []
    pages = {}

    def page_encode(pc, rd, target):
        pages_off = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
        return 0x90000000 | ((pages_off & 3) << 29) | (((pages_off >> 2) & 0x7FFFF) << 5) | rd

    def branch_encode(pc, word, target, link=None):
        link = (word >> 31) & 1 if link is None else link
        delta = target - pc
        if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
            raise ValueError(f"branch range: {pc:#x}->{target:#x}")
        return (0x94000000 if link else 0x14000000) | ((delta >> 2) & 0x3FFFFFF)

    for idx, i in enumerate(ins):
        pc_new = new_va + (i.address - va)
        w = struct.unpack_from("<I", out, i.address - va)[0]
        ops = i.operands
        if i.mnemonic in ("b", "bl") and ops and ops[0].type == capstone.CS_OP_IMM:
            t = ops[0].imm & MASK
            if va <= t < va + len(data):
                continue  # interne : l'offset relatif survit au déplacement
            if t not in mapping:
                raise ValueError(f"external bl inconnu: {t:#x} @ {i.address:#x}")
            nw = branch_encode(pc_new, w, mapping[t])
            struct.pack_into("<I", out, i.address - va, nw)
            rewrites.append((i.address, "b", t, mapping[t]))
        elif i.mnemonic == "adrp":
            # rd MACHINE (bits 4-0 du mot) — ops[0].reg est l'enum capstone
            # (X8=194…) : l'ORer dans un encodage corrompt Rd + immhi.
            pages[ops[0].reg] = (i.address, ops[1].imm & MASK, w, w & 0x1F)
        elif pages:
            # consommateur ?
            key = None
            if i.mnemonic == "add" and len(ops) == 3 and ops[1].type == capstone.CS_OP_REG \
                    and ops[2].type == capstone.CS_OP_IMM and ops[0].reg in pages:
                key, disp, edit = ops[0].reg, ops[2].imm, "add"
            elif ops and ops[-1].type == capstone.CS_OP_MEM and ops[-1].mem.base in pages:
                key, disp, edit = ops[-1].mem.base, ops[-1].mem.disp, "mem"
            if key is None:
                continue
            adrp_at, page, adrp_w, rd = pages.pop(key)
            resolved = page + disp
            if va <= resolved < va + len(data):
                continue  # interne
            if resolved not in mapping:
                raise ValueError(f"external adrp inconnu: {resolved:#x} @ {adrp_at:#x}")
            target = mapping[resolved]
            new_adrp = page_encode(pc_new - (i.address - adrp_at), rd, target)
            struct.pack_into("<I", out, adrp_at - va, new_adrp)
            if edit == "add":
                # garder sf/op/S/opcode/Rn/Rd d'origine (add xN,xN,#imm a déjà
                # Rn=Rd=rd), effacer imm12, poser l'offset page de la cible.
                if (w & 0xFFC003FF) != (0x91000000 | (rd << 5) | rd):
                    raise ValueError(f"add inattendu @ {i.address:#x}: {w:#x}")
                nw = (w & 0xFFC003FF) | ((target & 0xFFF) << 10)
            else:
                # ldr/str [xN,#imm] : imm12 scalé par la taille d'accès
                # (size = bits 31-30 : x=8, w=4, h=2, b=1) — uniquement la
                # forme imm unsigned (0101 1001 00…) ; ldur/stxp/etc : refus.
                if (w & 0x3B000000) != 0x39000000:
                    raise ValueError(f"consommateur non supporté: {i.mnemonic} @ {i.address:#x}")
                scale = 1 << ((w >> 30) & 3)
                new_disp = target - (target & ~0xFFF)
                if new_disp % scale:
                    raise ValueError(f"imm12 non représentable: {target:#x}")
                nw = (w & ~0x003FFC00) | (((new_disp // scale) & 0xFFF) << 10)
            struct.pack_into("<I", out, i.address - va, nw)
            rewrites.append((adrp_at, "adrp", resolved, target))

    # self-test (standard M1) : re-désassembler le corps réécrit et vérifier
    # que chaque paire ré-écrite re-résout vers la cible attendue, et que
    # les bl externes pointent sur leurs cibles — raise si incohérence.
    vin = list(MD.disasm(bytes(out), new_va))
    pending = {}
    resolved_pairs = []
    bls = []
    for i in vin:
        if i.mnemonic.startswith("."):
            continue
        ops = i.operands
        if i.mnemonic in ("b", "bl") and ops and ops[0].type == capstone.CS_OP_IMM:
            bls.append((i.mnemonic, ops[0].imm & MASK))
        elif i.mnemonic == "adrp":
            pending[ops[0].reg] = (i.address, ops[1].imm & MASK)
        elif pending:
            key = None
            if i.mnemonic == "add" and len(ops) == 3 and ops[1].type == capstone.CS_OP_REG \
                    and ops[2].type == capstone.CS_OP_IMM and ops[0].reg in pending:
                key, disp = ops[0].reg, ops[2].imm
            elif ops and ops[-1].type == capstone.CS_OP_MEM and ops[-1].mem.base in pending:
                key, disp = ops[-1].mem.base, ops[-1].mem.disp
            if key is not None:
                adrp_pc, page = pending.pop(key)
                resolved_pairs.append((page + disp, adrp_pc))
    for _, kind, orig, new in rewrites:
        if kind == "adrp" and all(p != new for p, _ in resolved_pairs):
            raise ValueError(f"self-test: paire ne re-résout pas vers {new:#x} (orig {orig:#x})")
        if kind == "b" and all(t != new for _, t in bls):
            raise ValueError(f"self-test: bl ne pointe pas vers {new:#x}")
    return bytes(out), rewrites


def verify_modern(kernel):
    for name, address in C.MODERN.items():
        if kernel.read(address, 16) != C.STOCK[name]:
            raise ValueError(f"SKS modern encoder not stock: {name}")
    for name, address in C.V0.items():
        if address is None:
            continue
        if kernel.read(address, 16) != C.V0_STOCK[name]:
            raise ValueError(f"SKS v0 not stock: {name}")
    return True


def adapt(kernel, work, claims=None):
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    claims = list(claims or ())
    verify_modern(kernel)
    code, labels = k18.assemble(Path(__file__).with_suffix(".S"),
                                work / "sks_rpc_18.o")
    code = bytearray(code)
    donor = k18.Kernel(DONOR)
    base = None
    bodies = {}
    total = len(code)
    for op, (lo, hi) in C.V0_DONOR.items():
        total += hi - lo
    from sep_endpoint_18 import allocate
    base = allocate(kernel, total, claims)
    # ---- corps donor relocalisés
    v0 = dict(C.V0)   # media_create/media_unwrap/backup natifs 18
    cursor = base + len(code)
    all_rewrites = {}
    for op, (lo, hi) in C.V0_DONOR.items():
        raw = donor.read(lo | S, hi - lo)
        mapping = dict(EXTERNALS)
        mapping[REQ_INIT_DONOR] = base + labels["req_init_local"]
        moved, rewrites = relocate_body(raw, lo, cursor, mapping)
        code += moved
        v0[op] = cursor | S
        all_rewrites[op] = [(hex(a), k, hex(o), hex(n)) for a, k, o, n in rewrites]
        cursor += len(moved)
    # ---- stubs call_* -> cibles v0
    for name in C.MODERN:
        op = name.rsplit("_", 1)[0]
        k18.fix_call(code, labels, "call_" + name, base, v0[op],
                     link=(name != "sks61_v1"))
    # ---- getter du req_init local
    k18.fix_call(code, labels, "call_req_getter", base, REQ_GETTER_18)
    # ---- écriture cave + hooks
    kernel.write(base | S, bytes(code))
    edits = []
    for name in C.MODERN:
        address = C.MODERN[name]
        before = kernel.read(address, 4)
        kernel.write(address, struct.pack(
            "<I", k18.branch(address, base + labels[name])))
        edits.append(dict(name=name, address=hex(address), before=before.hex(),
                          after=kernel.read(address, 4).hex(),
                          target=hex(base + labels[name])))
    (work / "sks_rpc_18.bin").write_bytes(code)
    report = dict(build=C.BUILD, installed=list(C.MODERN),
                  v0={k: (hex(v) if v else None) for k, v in v0.items()},
                  cave=dict(address=hex(base), size=len(code),
                            sha256=hashlib.sha256(bytes(code)).hexdigest()),
                  donor_rewrites=all_rewrites,
                  labels={n: hex(base + off) for n, off in labels.items()},
                  edits=edits, req_init=hex(base + labels["req_init_local"]),
                  getter_18=hex(REQ_GETTER_18),
                  cave_claim=[hex(base), hex(base + len(code))])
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
