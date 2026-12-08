#!/usr/bin/env python3
"""verify18 — vérification byte-exact du kernel 22M84 patché M2.

Standard M1 : re-désassemblage capstone aux adresses des contrats. Deux
familles de tests :
  1. DIFF GLOBAL : chaque octet qui diffère du stock doit être dans une
     fenêtre déclarée (hook, cave, site sandbox, LC __PRELINK_INFO,
     extension) — attrape toute corruption au-delà des sites.
  2. SÉMANTIQUE : branches décodées vers les caves, paires adrp+consommateur
     re-résolues vers les cibles 18, corps donor re-résolus vs kernel 19H422,
     table LSE re-lue, blobs comparés aux fichiers M1, table RPC 82 intacte.
Run : repos/refract/.venv/bin/python verify18.py  (capstone requis)
"""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "sandbox"))
import k18  # noqa: E402
import capstone  # noqa: E402
import sandbox_18 as SB  # noqa: E402  (contrat M1 : J42D/IPAD7C)
import sks_rpc_18 as SK  # noqa: E402  (contrat M1 : EXTERNALS/donor)
from sandbox_18_graft import references  # noqa: E402

S = 0xFFFFFFF000000000
ROOT = HERE.parent
STOCK = ROOT / "kernels" / "kernel.22M84.j42d.raw"
PATCHED = HERE / "build" / "kernel.22M84.patched.raw"
REPORT = json.loads((HERE / "build" / "build18.report.json").read_text())
MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
MD.detail = True

import importlib.util  # noqa: E402


def _contract(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "contracts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SKS_C = _contract("sks_contract_18")
LSE_C = _contract("lse_emul_18")

results = []


def V(x):
    """int depuis int ou chaîne hex (contrats/rapport mélangent les deux)."""
    return int(x, 16) if isinstance(x, str) else x


def check(name, ok, detail=""):
    results.append((bool(ok), name, detail))


def b_target(kernel, va):
    """Décode un B/BL 4 octets à va (full-VA) → cible VA, None sinon."""
    w = kernel.word(va)
    if (w & 0x7C000000) != 0x14000000:
        return None
    imm = w & 0x3FFFFFF
    if imm & 0x2000000:
        imm -= 0x4000000
    return (va & ~0x3) + imm * 4


def disas(kernel, va, size):
    return [i for i in MD.disasm(bytes(kernel.read(va, size)), va)
            if not i.mnemonic.startswith(".")]


def adrp_pair_targets(kernel, va, size):
    """[(adrp_va, cons_va, cible_résolue, mnemonic)] — paires adrp+consommateur."""
    res, pending = [], {}
    for i in disas(kernel, va, size):
        ops = i.operands
        if i.mnemonic == "adrp":
            pending[ops[0].reg] = (i.address, ops[1].imm & k18.MASK64)
        elif pending:
            key = disp = None
            if i.mnemonic == "add" and len(ops) == 3 \
                    and ops[1].type == capstone.CS_OP_REG \
                    and ops[2].type == capstone.CS_OP_IMM and ops[0].reg in pending:
                key, disp = ops[0].reg, ops[2].imm
            elif ops and ops[-1].type == capstone.CS_OP_MEM and ops[-1].mem.base in pending:
                key, disp = ops[-1].mem.base, ops[-1].mem.disp
            if key is not None:
                a_pc, page = pending.pop(key)
                res.append((a_pc, i.address, page + disp, i.mnemonic))
    return res


def call_targets(kernel, va, size):
    """Cibles full-VA des b/bl d'une zone."""
    out = []
    for i in disas(kernel, va, size):
        if i.mnemonic in ("b", "bl") and i.operands \
                and i.operands[0].type == capstone.CS_OP_IMM:
            out.append((i.mnemonic, i.operands[0].imm & k18.MASK64))
    return out


def main():
    stock = k18.Kernel(STOCK)
    k = k18.Kernel(PATCHED)
    rep = REPORT
    bv, sep, sks, lse, sb = (rep["boot_volumes"], rep["sep_endpoint"],
                            rep["sks_rpc"], rep["lse_emul"], rep["sandbox"])
    j42d = SB.J42D
    ipad = SB.IPAD7C

    # ============ 0. Mach-O sanity ============
    check("macho.magic", bytes(k.data[:4]) == b"\xcf\xfa\xed\xfe", "feedfacf")
    ext = int(sb["extension"], 16)
    check("macho.size", len(k.data) == len(stock.data) + ext,
          f"{len(stock.data):#x} + {ext:#x} = {len(k.data):#x}")
    bad = [s["name"] for s in k.segs if s["fo"] + s["fs"] > len(k.data)]
    check("macho.segments", not bad, f"{len(k.segs)} segments" + (f" hors-fichier: {bad}" if bad else ""))

    # ============ 1. DIFF GLOBAL confiné aux fenêtres ============
    W = []  # (offset fichier, taille, nom)

    def w_va(va_unslid, size, name):
        W.append((k.offset((va_unslid | S), size), size, name))

    def w_file(off, size, name):
        W.append((off, size, name))

    # hooks (1 mot chacun)
    w_va(int(bv["hook"], 16) & ~S, 4, "bv.hook")
    w_va(int(sep["init"], 16) & ~S, 4, "sep.hook")
    w_va(int(lse["hook"], 16) & ~S, 4, "lse.hook")
    for e in sks["edits"]:
        w_va(int(e["address"], 16) & ~S, 4, f"sks.hook.{e['name']}")
    # caves
    w_va(int(bv["cave"], 16) & ~S, int(bv["cave_size"]), "bv.cave")
    w_va(int(sep["code"], 16) & ~S, int(sep["code_size"]), "sep.cave")
    w_va(int(sks["cave"]["address"], 16) & ~S, int(sks["cave"]["size"]), "sks.cave")
    w_va(int(lse["cave"], 16) & ~S, int(lse["size"]), "lse.cave+table")
    # sites sandbox (J42D : [2]=adrp, [3]=movz ; ops/param30/q0 depuis report)
    sites = sb["sites"]
    w_va(j42d["builtin_b"][2], 8, "sb.load_b (adrp+add)")
    w_va(j42d["builtin_b"][3], 8, "sb.size_b (movz/movk)")
    w_va(j42d["platform"][2], 8, "sb.load_p (adrp+add)")
    w_va(j42d["platform"][3], 8, "sb.size_p (movz/movk)")
    w_va(int(sites["ops"], 16), 4, "sb.ops")
    w_va(int(sites["param30"], 16), 8, "sb.param30")
    w_va(int(sites["q0"], 16), 16, "sb.q0")
    # refs LSE repointées (adrp+add vers la nouvelle table)
    for pc, _kind in LSE_C.REFS:
        w_va(pc, 8, f"lse.ref.{pc:#x}")
    # LC __PRELINK_INFO (vmsize@+32, filesize@+48)
    seg_pi = next(s for s in k.segs if s["name"] == "__PRELINK_INFO")
    w_file(seg_pi["cmd_at"] + 32, 8, "lc.vmsize")
    w_file(seg_pi["cmd_at"] + 48, 8, "lc.filesize")
    # extension (blobs greffés)
    w_file(int(sb["new_file_off"], 16), ext, "sb.extension")

    n_stock = len(stock.data)
    outside, n_diff = [], 0
    for off in range(0, n_stock, 8):
        a, b = stock.data[off:off + 8], k.data[off:off + 8]
        if a != b:
            for q in range(8):
                o = off + q
                if o < n_stock and stock.data[o] != k.data[o]:
                    n_diff += 1
                    if not any(lo <= o < lo + sz for lo, sz, _ in W):
                        outside.append(o)
    check("diff.confined", not outside,
          f"{n_diff} octets modifiés, tous dans {len(W)} fenêtres déclarées"
          + (f" ; HORS FENÊTRE : {[hex(x) for x in outside[:8]]}" if outside else ""))

    # ============ 2. boot_volumes ============
    cave = int(bv["cave"], 16)
    got = b_target(k, int(bv["hook"], 16) | S)
    check("bv.hook", got == cave, f"{bv['hook']} -> {got and hex(got & ~S)}")
    ins = disas(k, cave, int(bv["code_size"]))
    bls = {t & ~S for m, t in call_targets(k, cave, int(bv["code_size"])) if m == "bl"}
    bs = {t & ~S for m, t in call_targets(k, cave, int(bv["code_size"])) if m == "b"}
    check("bv.bl_get_property", int(bv["get_property"], 16) in bls, "IODTGetProperty")
    check("bv.b_ready", int(bv["ready"], 16) in bs, f"ready {bv['ready']}")
    check("bv.b_error", int(bv["error"], 16) in bs, f"error {bv['error']}")
    check("bv.b_snprintf", int(bv["snprintf"], 16) in bs, "autres rôles -> snprintf")
    check("bv.ldrh_role", any(i.mnemonic == "ldrh" and "w27" in i.op_str for i in ins),
          "rôle lu (ldrh w27)")
    check("bv.role_zero", any(i.mnemonic == "mov" and i.op_str == "x27, #0" for i in ins),
          "role=0 en sortie")
    prop = False
    for i in ins:
        if i.mnemonic == "adr" and "#" in i.op_str:
            tgt = int(i.op_str.split("#")[1], 16)
            if bytes(k.read(tgt, 12)) == b"vol.fs_spec\0":
                prop = True
    check("bv.adr_property", prop, "vol.fs_spec (fstab APFS)")

    # ============ 3. sep_endpoint ============
    cave, size = int(sep["code"], 16), int(sep["code_size"])
    got = b_target(k, int(sep["init"], 16) | S)
    check("sep.hook_sks_init", got == cave, f"SKS_INIT -> {got and hex(got & ~S)}")
    ins = disas(k, cave, size)
    pairs = adrp_pair_targets(k, cave, size)
    check("sep.callback", sum(1 for _, _, t, _ in pairs
                              if t == int(sep["callback"], 16) | S) == 1,
          f"adrp+add -> callback {sep['callback']}")
    ct = call_targets(k, cave, size)
    bls = {t & ~S for m, t in ct if m == "bl"}
    for name, want in sep["calls"].items():
        check(f"sep.bl.{name}", (int(want, 16) & ~S) in bls, f"{want}")
    slots = set()
    for n, a in enumerate(ins):
        if a.mnemonic != "ldr" or not a.op_str.startswith("x8, [x8"):
            continue
        if not any(b2.mnemonic == "blr" and b2.op_str == "x8" for b2 in ins[n + 1:n + 7]):
            continue
        for off in (0x550, 0x490, 0x378, 0xA0, 0xB0, 0x558, 0x100, 0x108):
            if f"[x8, #{off:#x}]" in a.op_str:
                slots.add(off)
    check("sep.vtable_slots",
          {0x550, 0x490, 0x378, 0xA0, 0xB0, 0x558, 0x100, 0x108} <= slots,
          f"slots blr : {sorted(slots)}")
    txt = [f"{i.mnemonic} {i.op_str}" for i in ins]
    check("sep.field_endpoint", any("#0x148" in t for t in txt), "endpoint @+0x148")
    check("sep.field_buffers", any("#0x138" in t for t in txt)
          and any("#0x140" in t for t in txt), "in/out @+0x138/0x140")
    check("sep.field_state", any("#0xdc" in t for t in txt), "state @+0xdc")
    check("sep.field_page_size", any("#0x1ac" in t for t in txt), "page_size @+0x1ac")
    check("sep.mailbox", any("#0x199" in t for t in txt), "mailbox @+0x199")
    check("sep.alloc_sizes", any(i.op_str == "w2, #0x4000" for i in ins)
          and any(i.op_str == "w3, #0x1000" for i in ins), "buffers 0x4000/0x1000")
    w148 = 0xF9400000 | ((0x148 // 8) << 10) | (19 << 5)
    check("sep.ldr148_word", any(i.bytes == struct.pack("<I", w148) for i in ins),
          f"ldr x0,[x19,#0x148] = {w148:#x}")
    check("sep.pre_input_bind",
          k.word(int(sep["labels"]["sks_input_bind_failed"], 16) - 4) == 0xAA1603FB,
          "mov x27,x22 avant stub input-bind")
    check("sep.pre_output_bind",
          k.word(int(sep["labels"]["sks_output_bind_failed"], 16) - 4) == 0xAA1403F7,
          "mov x23,x20 avant stub output-bind")
    check("sep.dormant_in_cave",
          all(cave <= int(sep["labels"][n], 16) < cave + size for n in sep["dormant"]),
          f"{len(sep['dormant'])} fonctions dormantes (wake/irq/services)")
    check("sep.no_wake_hook",
          stock.word(int(sep["calls"]["sep_assert_wait"], 16) | S)
          == k.word(int(sep["calls"]["sep_assert_wait"], 16) | S),
          "callers natifs intacts (wake 18 morte, pas de hook)")

    # ============ 4. sks_rpc ============
    cave = int(sks["cave"]["address"], 16)
    for e in sks["edits"]:
        at = int(e["address"], 16) | S
        wb = k.read(at, 4).hex()
        check(f"sks.{e['name']}.word", wb == e["after"],
              f"{wb} (attendu {e['after']})")
        check(f"sks.{e['name']}.target", b_target(k, at) == int(e["target"], 16),
              f"-> {e['target']}")
    for lbl, key in (("call_media_create_v1", "media_create"),
                     ("call_media_unwrap_v1", "media_unwrap"),
                     ("call_backup_rewrap_v1", "backup_rewrap")):
        at = int(sks["labels"][lbl], 16)
        check(f"sks.stub.{key}", b_target(k, at) == int(sks["v0"][key], 16),
              f"-> {sks['v0'][key]}")
    # corps donor : octets identiques hors réécritures + re-résolution des cibles
    donor = k18.Kernel(SK.DONOR)
    ext_map = dict(SK.EXTERNALS)
    ext_map[SK.REQ_INIT_DONOR] = int(sks["req_init"], 16)
    for op in SKS_C.V0_DONOR:
        lo, hi = int(SKS_C.V0_DONOR[op][0]), int(SKS_C.V0_DONOR[op][1])
        cave_va = int(sks["v0"][op], 16)
        d = bytes(donor.read(lo, hi - lo))
        c = bytes(k.read(cave_va, hi - lo))
        rw = set()
        for r in sks["donor_rewrites"][op]:
            o = int(r[0], 16) - lo
            rw |= {o, o + 4, o + 8}  # adrp + consommateur (≤ 2 instr. après)
        stray = [o for o in range(0, hi - lo, 4) if d[o:o + 4] != c[o:o + 4] and o not in rw]
        check(f"sks.donor.{op}.bytes", not stray,
              f"{len(rw)} réécrits, {hi - lo} octets"
              + (f" ; INATTENDUS : {[hex(x) for x in stray[:4]]}" if stray else ""))
        pairs = {t for _, _, t, _ in adrp_pair_targets(k, cave_va, hi - lo)}
        bls = {t & ~S for m, t in call_targets(k, cave_va, hi - lo) if m == "bl"}
        bad_rw = []
        for at, kind, orig, new in sks["donor_rewrites"][op]:
            at, new = int(at, 16), int(new, 16)
            ok = (new | S in pairs) if kind == "adrp" else ((new & ~S) in bls)
            if not ok:
                bad_rw.append(f"{at & ~S:#x}->{new & ~S:#x}")
        check(f"sks.donor.{op}.targets", not bad_rw,
              f"{len(sks['donor_rewrites'][op])} cibles 18 re-résolues"
              + (f" ; RATEES : {bad_rw[:4]}" if bad_rw else ""))
    # req_init_local
    ri = int(sks["req_init"], 16)
    ins = disas(k, ri, 0x34)
    check("sks.req_init.getter", (SK.REQ_GETTER_18 & ~S) in
          {t & ~S for m, t in call_targets(k, ri, 0x34) if m == "bl"},
          "getter 0x660c0f0")
    check("sks.req_init.zero50", any(i.mnemonic == "movi" for i in ins)
          and sum(1 for i in ins if i.mnemonic == "stp" and "q0" in i.op_str) == 2
          and any(i.mnemonic == "str" and "q0" in i.op_str for i in ins),
          "0x50 octets zéroés")
    check("sks.req_init.field14", any(i.mnemonic == "stur" and "#0x14" in i.op_str for i in ins),
          "stur x0,[x19,#0x14]")
    # table RPC 82
    t_addr, t_cnt = V(SKS_C.RPC_TABLE["address"]), SKS_C.RPC_TABLE["count"]
    check("sks.rpc82.intact",
          k.read(t_addr | S, t_cnt * 8) == stock.read(t_addr | S, t_cnt * 8),
          f"{t_cnt} entrées @0x6eb4188 intactes")
    entries = struct.unpack(f"<{t_cnt}Q", k.read(t_addr | S, t_cnt * 8))
    bad_site = [e["name"] for e in sks["edits"]
                if V(SKS_C.MODERN.get(e["name"])) != V(e["address"])]
    check("sks.hooks_at_contract_modern", not bad_site,
          "8 sites = MODERN du contrat" + (f" ; ÉCARTS : {bad_site}" if bad_site else ""))
    in_exec = sum(1 for e in entries
                  if any(s2["vm"] <= e < s2["vm"] + s2["fs"]
                         for s2 in k.segs if s2["fs"] and (s2["prot"] & 4)))
    check("sks.rpc82.exec_entries", in_exec == t_cnt,
          f"{in_exec}/{t_cnt} entrées dans du texte exécutable")

    # ============ 5. lse_emul ============
    cave, size = int(lse["cave"], 16), int(lse["size"])
    got = b_target(k, int(lse["hook"], 16) | S)
    check("lse.hook", got == cave, f"EL0 {lse['hook']} -> {got and hex(got & ~S)}")
    check("lse.back_word_intact", k.word(int(lse["back"], 16) | S) == LSE_C.BACK_WORD,
          f"{LSE_C.BACK_WORD:#x}")
    check("lse.done_word_intact", k.word(int(lse["done"], 16) | S) == LSE_C.DONE_WORD,
          f"{LSE_C.DONE_WORD:#x}")
    bs = {t for m, t in call_targets(k, cave, size) if m == "b"}
    check("lse.cave_back", int(lse["back"], 16) | S in bs, f"BACK -> {lse['back']}")
    check("lse.cave_done", int(lse["done"], 16) | S in bs, f"DONE -> {lse['done']}")
    ins = disas(k, cave, size)
    rec = next((i.address & ~S for i in ins
                if i.bytes == struct.pack("<I", 0x6B14011F)), None)
    check("lse.recover_cmp", rec is not None, f"cmp w8,w20 @ {rec and hex(rec)}")
    # 5 refs repointées vers la nouvelle table (base ou end)
    new_table, new_end = int(lse["table"], 16), int(lse["table_end"], 16)
    for pc, kind in LSE_C.REFS:
        want = new_table if kind == "base" else new_end
        pairs = adrp_pair_targets(k, pc | S, 16)
        got = pairs[0][2] & ~S if pairs else None
        check(f"lse.ref.{pc:#x}", got == want, f"-> {got and hex(got)} (attendu {want:#x})")
    got = adrp_pair_targets(k, LSE_C.PANIC_REF | S, 16)
    check("lse.panic_ref_unpatched", got and (got[0][2] & ~S) == LSE_C.TABLE_END,
          f"-> {got and hex(got[0][2] & ~S)} (table native conservée)")
    # table : 10 rangées natives re-liées + 1 rangée LL/SC cave
    rows = [struct.unpack_from("<3q", k.read(new_table | S, 11 * 0x18), i * 0x18)
            for i in range(11)]
    old = [struct.unpack_from("<3q", stock.read(LSE_C.TABLE | S, LSE_C.ENTRIES * 0x18), i * 0x18)
           for i in range(LSE_C.ENTRIES)]
    check("lse.table_native10",
          all(tuple((LSE_C.TABLE + v) - new_table for v in old[i]) == rows[i]
              for i in range(LSE_C.ENTRIES)),
          f"{LSE_C.ENTRIES} rangées copyio re-liées (cibles absolues inchangées)")
    ll0, ll1 = int(lse["ll"][0], 16) & ~S, int(lse["ll"][1], 16) & ~S
    rec_ldp = rec - 4  # ldp x8,x9,[sp],#0x20 : restauration AVANT le cmp
    check("lse.recover_ldp", k.word((rec - 4) | S) == 0xA8C227E8,
          f"ldp x8,x9,[sp],#0x20 @ {rec_ldp:#x}")
    check("lse.table_ll_row",
          rows[10] == (ll0 - new_table, ll1 - new_table, rec_ldp - new_table),
          f"LL/SC cave ({ll0 - new_table:#x}, {ll1 - new_table:#x}, {rec_ldp - new_table:#x})")
    check("lse.entries", int(lse["entries"]) == 11, "10 natives + 1 émulation")

    # ============ 6. sandbox ============
    va_b, va_p = int(sb["builtin_b"]["va"], 16), int(sb["platform"]["va"], 16)
    pairs = adrp_pair_targets(k, j42d["builtin_b"][2] | S, 16)
    check("sandbox.load_b", pairs[0][2] == va_b | S, f"-> {pairs[0][2] & ~S:#x}")
    pairs = adrp_pair_targets(k, j42d["platform"][2] | S, 16)
    check("sandbox.load_platform", pairs[0][2] == va_p | S, f"-> {pairs[0][2] & ~S:#x}")
    blob_b = (ROOT / "sandbox" / "ipad7c.builtin_b.bin").read_bytes()
    blob_p = (ROOT / "sandbox" / "ipad7c.platform.bin").read_bytes()
    m, k2 = struct.unpack("<II", k.read(j42d["builtin_b"][3] | S, 8))
    check("sandbox.size_b", (m, k2) == k18.movz_movk_for(m & 0x1F, len(blob_b)),
          f"movz/movk w{m & 0x1F} = {len(blob_b)}")
    m, k2 = struct.unpack("<II", k.read(j42d["platform"][3] | S, 8))
    check("sandbox.size_p", (m, k2) == k18.movz_movk_for(m & 0x1F, len(blob_p)),
          f"movz/movk w{m & 0x1F} = {len(blob_p)}")
    check("sandbox.blob_b", k.read(va_b | S, len(blob_b)) == blob_b,
          f"{len(blob_b)} octets == ipad7c.builtin_b.bin")
    check("sandbox.blob_p", k.read(va_p | S, len(blob_p)) == blob_p,
          f"{len(blob_p)} octets == ipad7c.platform.bin")
    check("sandbox.ops", k.word(int(sites["ops"], 16) | S)
          == 0x52800000 | (ipad["platform_ops"] << 5) | 8,
          f"mov w8,#0x{ipad['platform_ops']:x}")
    m, k2 = struct.unpack("<II", k.read(int(sites["param30"], 16) | S, 8))
    check("sandbox.param30", (m, k2) == k18.movz_movk_for(9, ipad["platform_30"]),
          f"movz/movk w9 = 0x{ipad['platform_30']:x}")
    check("sandbox.q0", struct.unpack("<QQ", k.read(int(sites["q0"], 16) | S, 16))
          == (ipad["platform_q0v0"], ipad["platform_q0v1"]),
          f"({hex(ipad['platform_q0v0'])}, {hex(ipad['platform_q0v1'])})")
    seg_pi_s = next(s for s in stock.segs if s["name"] == "__PRELINK_INFO")
    check("sandbox.seg_extended",
          seg_pi["fs"] == seg_pi_s["fs"] + ext and seg_pi["vs"] == seg_pi_s["vs"] + ext,
          f"__PRELINK_INFO fs {seg_pi_s['fs']:#x}+{ext:#x} vs {seg_pi_s['vs']:#x}+{ext:#x}")
    # refs sur les blobs greffés : adrp/code → uniquement les 2 loads repointés ;
    # pointeurs 8-octets → tolérés ssi octets identiques au stock (trailers
    # __LINKEDIT préexistants qui pointaient déjà hors de tout segment stock)
    refs = references(k, va_b | S, (va_p + len(blob_p)) | S)
    srcs = {j42d["builtin_b"][2], j42d["platform"][2]}
    stray, stock_dead = [], []
    for tgt, src in refs:
        if isinstance(src, int) and (src & ~S) in srcs:
            continue
        if not isinstance(src, int) and src.startswith("ptr@file+"):
            off = int(src.split("+")[1], 16)
            if stock.data[off:off + 8] == k.data[off:off + 8]:
                stock_dead.append((hex(tgt & ~S), src))
                continue
        stray.append((hex(tgt & ~S) if isinstance(tgt, int) else tgt, src))
    check("sandbox.code_refs_clean",
          not [r for r in stray if isinstance(r[1], int)],
          f"refs adrp : uniquement les 2 loads repointés")
    check("sandbox.ptr_refs_stock",
          not [r for r in stray if not isinstance(r[1], int)],
          f"{len(stock_dead)} pointeurs stock hors-segment inchangés (trailers __LINKEDIT)"
          + (f" ; MODIFIÉS : {stray[:4]}" if stray else ""))
    check("sandbox.builtin_a_intact",
          k.read(j42d["builtin_a"][0] | S, 0x1000) == stock.read(j42d["builtin_a"][0] | S, 0x1000),
          "builtin A tvOS intact (miroir 16.6)")

    # ============ 7. strip_tv (garde M2) ============
    check("strip.selection", rep["strip_tv"]["selection"] == 9, "9 cibles sélectionnées")
    check("strip.dependents", rep["strip_tv"]["dependents"] == 0,
          "0 dépendant OSBundleLibraries (peeling physique = M3)")

    # ============ résumé ============
    ok = sum(1 for o, _, _ in results if o)
    for o, name, detail in results:
        print(f"{'OK  ' if o else 'FAIL'} {name:30s} {detail}")
    print(f"\n{ok}/{len(results)} vérifications OK"
          + ("" if ok == len(results) else "  ← ÉCHECS"))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
