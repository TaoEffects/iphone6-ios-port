#!/usr/bin/env python3
"""sandbox_18_graft — collections CommCenter/ptpd du mix 18 (22M84).

Greffe la collection builtin B + le profile platform de l'iPadOS 18.7.12
(22H390, blobs extraits M1 dans mix18/sandbox/) dans une EXTENSION du
segment __PRELINK_INFO du kernel j42d 22M84, puis repointe les loads
(mécanisme sandbox_collection.py 16.6 — le load Darwin 24 prend (config,
nom, blob, taille, callback), le blob est utilisé EN PLACE).

Pourquoi l'extension : builtin B iPad = 0xe7671 (+75 % vs tvOS) et platform
iPad = 0x22cb9 > le trou tvOS (0x22029) — aucun espace contigu n'existe
(parcours M2 : plus grand trou natif __PLK_TEXT_EXEC = 0x28e4). Le kernel
kc_expand 16 a prouvé au boot l'extension de __PRELINK_INFO (vmsize/filesize,
le parseur lit la SECTION __info de taille inchangée). __PRELINK_INFO est le
dernier segment VM (fin 0x7e6c000) ET fichier (fin 0x2878000) — l'extension
est une pure append.

Deltas vs tvOS conservés : builtin A (seconde collection) INTACT (miroir du
16.6 qui gardait la seconde collection). Les blobs tvOS morts (B + platform)
ne sont PAS zeroés (l'espace n'est pas réutilisé) mais un scan de références
prouve qu'aucun code ne les lit après repointage (méthode _references 16.6).
"""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sandbox"))
import sandbox_18 as C  # noqa: E402  (contrat M1, lecture seule)
import k18  # noqa: E402

S = 0xFFFFFFF000000000
BLOBS = Path(__file__).resolve().parents[1] / "sandbox"


def verify_stock(kernel):
    """Ré-exécute les 12 vérifications du contrat M1 avant toute écriture."""
    checks = C.verify(str(kernel.path), "j42d")
    bad = [n for n, (ok, _) in checks.items() if not ok]
    if bad:
        raise ValueError(f"contrat sandbox j42d FAIL: {bad}")
    return len(checks)


def references(kernel, lo, hi):
    """Adresses dans [lo,hi) référencées par adrp+add/adrp+mem (tout le code)
    ou par pointeur 8 octets (tout le fichier). Miroir _references() 16.6."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    md.detail = True
    out = []
    for seg in kernel.segs:
        if seg["name"] not in ("__TEXT_EXEC", "__PLK_TEXT_EXEC") or not seg["fs"]:
            continue
        code = bytes(kernel.data[seg["fo"]:seg["fo"] + seg["fs"]])
        pages = {}
        for i in md.disasm(code, seg["vm"]):
            if i.mnemonic.startswith("."):
                continue  # capstone skipdata padding
            ops = i.operands
            if i.mnemonic == "adrp":
                pages[ops[0].reg] = (ops[1].imm & 0xFFFFFFFFFF, i.address)
            elif pages:
                key = None
                if i.mnemonic == "add" and len(ops) == 3 and ops[1].type == capstone.CS_OP_REG \
                        and ops[2].type == capstone.CS_OP_IMM and ops[0].reg in pages:
                    key, disp = ops[0].reg, ops[2].imm
                elif ops and ops[-1].type == capstone.CS_OP_MEM and ops[-1].mem.base in pages:
                    key, disp = ops[-1].mem.base, ops[-1].mem.disp
                if key is not None:
                    base, pc = pages.pop(key)
                    t = base + disp
                    if lo <= t < hi:
                        out.append((t, pc))
    n = len(kernel.data) & ~7
    for off in range(0, n - 8, 8):
        v = struct.unpack_from("<Q", kernel.data, off)[0]
        if lo <= v < hi:
            out.append((v, f"ptr@file+{off:#x}"))
    return out


def extend_prelink_info(kernel, increment):
    """__PRELINK_INFO += increment (vmsize/filesize, append fichier). Retourne
    (va_start, file_off_start) de la zone nouvelle."""
    seg = next(s for s in kernel.segs if s["name"] == "__PRELINK_INFO")
    pi_vm = seg["vm"]
    if seg["vm"] + seg["fs"] != max(s["vm"] + s["fs"] for s in kernel.segs) or \
            seg["fo"] + seg["fs"] != len(kernel.data):
        raise ValueError("__PRELINK_INFO n'est pas le segment terminal (vm/fichier)")
    # LC_SEGMENT_64 : vm, vmsize, fileoff, filesize @ cmd_at+24..+56
    at = seg["cmd_at"] + 24
    vm, vs, fo, fs = struct.unpack_from("<QQQQ", kernel.data, at)
    assert vm == pi_vm and fo == seg["fo"] and fs == seg["fs"]
    new_va = vm + vs
    new_off = fo + fs
    struct.pack_into("<Q", kernel.data, at + 8, vs + increment)    # vmsize
    struct.pack_into("<Q", kernel.data, at + 24, fs + increment)    # filesize
    seg["vs"] = vs + increment
    seg["fs"] = fs + increment
    kernel.data += bytes(increment)
    return new_va, new_off


def adapt(kernel, work, claims=None):
    work = Path(work)
    n_checks = verify_stock(kernel)
    j = C.J42D
    blob_b = (BLOBS / "ipad7c.builtin_b.bin").read_bytes()
    blob_p = (BLOBS / "ipad7c.platform.bin").read_bytes()
    assert len(blob_b) == C.IPAD7C["builtin_b"][1], len(blob_b)
    assert len(blob_p) == C.IPAD7C["platform"][1], len(blob_p)
    assert blob_b[:16] == C.IPAD7C["builtin_b"][4] and blob_p[:16] == C.IPAD7C["platform"][4]

    # 1) scan de références AVANT repointage : seuls les loads connus pointent
    #    sur les blobs qui vont devenir morts.
    known = {j["builtin_b"][2] | S, j["platform"][2] | S}
    for name, spec in (("builtin_b", j["builtin_b"]), ("platform", j["platform"])):
        blob, size, adrp, movz, _ = spec
        refs = references(kernel, blob | S, (blob + size) | S)
        stray = [(hex(t), hex(p) if isinstance(p, int) else p) for t, p in refs
                 if p not in known and not (isinstance(p, int) and p == adrp)]
        if stray:
            raise ValueError(f"refs inconnues sur {name} tvOS: {stray[:6]}")

    # 2) extension __PRELINK_INFO et placement des blobs
    increment = (len(blob_b) + len(blob_p) + 0x3FFF) & ~0x3FFF
    new_va, new_off = extend_prelink_info(kernel, increment)
    va_b = new_va
    va_p = (va_b + len(blob_b) + 15) & ~15
    kernel.data[new_off + (va_b - new_va):new_off + (va_b - new_va) + len(blob_b)] = blob_b
    kernel.data[new_off + (va_p - new_va):new_off + (va_p - new_va) + len(blob_p)] = blob_p

    # 3) repoint des loads + tailles + paramètres platform
    def repoint(pc, old, new):
        """pc unslid (contrat) ; old/new full-VA."""
        rd = kernel.word(pc | S) & 0x1F
        a, b = C.adrp_add_for(pc | S, rd, old)
        if (kernel.word(pc | S), kernel.word((pc + 4) | S)) != (a, b):
            raise ValueError(f"adrp+add drift @ {pc:#x}")
        a, b = C.adrp_add_for(pc | S, rd, new)
        kernel.write(pc | S, struct.pack("<II", a, b))

    def resize(pc, size):
        rd = kernel.word(pc | S) & 0x1F
        a, b = C.movz_movk_for(rd, size)
        kernel.write(pc | S, struct.pack("<II", a, b))

    repoint(j["builtin_b"][2], j["builtin_b"][0] | S, va_b | S)
    resize(j["builtin_b"][3], len(blob_b))
    repoint(j["platform"][2], j["platform"][0] | S, va_p | S)
    resize(j["platform"][3], len(blob_p))
    # ops + param30 + q0 (valeurs ipad7c)
    kernel.write(j["platform_ops_at"] | S, struct.pack(
        "<I", 0x52800000 | (C.IPAD7C["platform_ops"] << 5) | 8))
    a, b = C.movz_movk_for(9, C.IPAD7C["platform_30"])
    kernel.write(j["platform_30_at"] | S, struct.pack("<II", a, b))
    kernel.write(j["platform_q0"] | S, struct.pack(
        "<QQ", C.IPAD7C["platform_q0v0"], C.IPAD7C["platform_q0v1"]))

    report = dict(checks_pre=n_checks,
                 extension=hex(increment), new_va=hex(new_va), new_file_off=hex(new_off),
                 builtin_b=dict(va=hex(va_b), size=len(blob_b)),
                 platform=dict(va=hex(va_p), size=len(blob_p)),
                 builtin_a="intact (tvOS, miroir 16.6)",
                 dead_blobs="conservés (non zeroés — espace non réutilisé, scan refs OK)",
                 sites=dict(builtin_b_load=hex(j["builtin_b"][2]), platform_load=hex(j["platform"][2]),
                            ops=hex(j["platform_ops_at"]), param30=hex(j["platform_30_at"]),
                            q0=hex(j["platform_q0"])))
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
