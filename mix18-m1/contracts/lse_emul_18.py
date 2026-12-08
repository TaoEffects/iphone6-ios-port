#!/usr/bin/env python3
"""LSE EL0 emulation contract — tvOS 18.6 22M84 (xnu-11417.140.69~6).

Counterpart of patches/n56/ios16/impl/kc/lse_emul.py (16.6 20M73, HOOK 0x72bc3e8).
The A8 has no ARMv8.1 LSE; EL0 LSE traps to handle_uncategorized (EC=0). The
16.6 payload hooks the EL0 branch, decodes LDADD/LDCLR/LDEOR/LDSET/LD{S,U}{MAX,MIN}/
SWP/LDAPR/CAS with LDAXR/STLXR on user addresses, pc += 4, returns via the
function epilogue; the LL/SC range is registered in the copyio recovery table,
which must be moved to the cave (original 10 entries + 1) with all refs patched.

22M84 derivation (all byte-verified, see verify()):
 * __copyio_vectors section = the recovery table itself: 0x703dda0..0x703de90
   (10 rows x 0x18: start/end/recover offsets RELATIVE TO TABLE BASE — the
   walker does `pc - base` then compares; code windows 0x7187960..0x7187ce0
   in __TEXT_EXEC). Same shape as 16.6 (0x703aa80, 10 entries, 0xf0).
 * handle_uncategorized @ ~0x7301e58 (found via the panic string
   'Undefined kernel instruction: pc=%p instr=%x @%s:%d' @ 0x70501a2):
   - EL0 path: 0x7301f18 `b.eq 0x7302020` (cpsr & 0xc)==0
   - HOOK  = 0x7302020 `cmp w8, w20`   (16.6: 0x72bc3e8 `cmp w9, w21`)
     w8 = instruction & ~1 (masked at 0x7301f0c), w20 = 0xE7FFDEFE
     (movz/movk @ 0x7301ef4; the XNU udc-trap magic).
   - BACK  = 0x7302024 `b.ne 0x7302038` (word 0x540000a1 — SAME as 16.6)
     → w0=2 (EXC_BAD_INSTRUCTION) path.
   - DONE  = 0x7301f8c `ldur x8,[x29,#-0x28]` canary epilogue (identical
     register pops to 16.6's 0x72bc37c).
 * Saved-state layout UNCHANGED vs 16.6: flavor 0x14 = 32-bit (pc @ +0x44,
   cpsr @ +0x48), else 64-bit (pc @ +0x108, cpsr @ +0x110), x[] @ +8,
   instruction scratch [sp,#0x24] set at 0x7301ed4. lse_emul.S register
   offsets carry over as-is.
 * Table refs (adrp+add pairs — 16.6 had 6 patchable + 1 panic-path):
   walker-1 (0x7301034..0x7301088, sync-path recovery — same
   `sub pc,base; ldr row.start; cmp; b.lt; ldr row.end; cmp; b.ge` loop
   as 16.6's 0x72bb470..0x72bb4a0):
     0x7301038 x12 -> base   (0x7301050 sub x10,x10,x12)
     0x7301040 x24 -> end
     0x7301054 x23 -> base   (row pointer)
   walker-2 (exception-delivery path, outlined):
     0x7301188 x12 -> base
     0x7301230 x24 -> end
   panic-path ref (NOT patched, mirrors unpatched 16.6 0x71687e8):
     0x71889c8 x0 -> end   (in the canary/uds-fail panic helper @ 0x71889ac)

M2 payload deltas vs lse_emul.S (16.6):
 * recover path re-does `cmp w8, w20` (was `cmp w9, w21`) before `b BACK`.
 * 18.6 hook receives the instruction pre-masked in w8; raw word still at
   [sp,#0x24] (reload via [sp,#0x44] after the stp push, unchanged).
 * the terminate path gained `mov w8,w9` before `str x8,[sp,#0x30]`
   (0x730203c) — no impact, it is after BACK.
 * new_table must live in a cave reachable by adrp from 0x7301038..0x7301230
   (±1GB — any cave in the kernel image works, same as 16.6).

Self-test (stdlib only):
    python3 lse_emul_18.py <kernel.22M84.j42d.raw>
"""
import struct
import sys

K = 0xFFFFFFF000000000

# ---- 16.6 reference (for diff, not patched here) --------------------------
REF16 = dict(HOOK=0x72BC3E8, HOOK_WORD=0x6B15013F, BACK=0x72BC3EC, DONE=0x72BC37C,
             TABLE=0x703AA80, TABLE_END=0x703AB70, ENTRIES=10,
             REFS=[(0x72BB458, "base"), (0x72BB460, "end"), (0x72BB474, "base"),
                   (0x72BB5CC, "base"), (0x72BB654, "base"), (0x72BB7BC, "base")],
             PANIC_REF=0x71687E8)

# ---- 22M84 contract -------------------------------------------------------
TABLE = 0x703DDA0                # __TEXT,__copyio_vectors
TABLE_END = 0x703DE90            # 10 rows * 0x18 = 0xf0 (section size)
ENTRIES = 10
HOOK = 0x7302020                 # cmp w8, w20  (EL0 branch of handle_uncategorized)
HOOK_WORD = 0x6B14011F
BACK = 0x7302024                 # b.ne 0x7302038
BACK_WORD = 0x540000A1
DONE = 0x7301F8C                 # canary epilogue (normal-return of the function)
DONE_WORD = 0xF85D83A8           # ldur x8,[x29,#-0x28]
MAGIC = 0xE7FFDEFE               # w20 (movz #0xdefe; movk #0xe7ff,lsl#16)
MAGIC_AT = 0x7301EF4
HOOK_BL_PANIC = 0x730201C        # bl <panic-log> just before HOOK
STRING = 0x70501A2               # 'Undefined kernel instruction: pc=%p instr=%x @%s:%d'
STRING_AT_REF = 0x7302014        # adrp x0,<page>; add x0,x0,#0x1a2
EL0_BRANCH = 0x7301F18           # b.eq HOOK (cpsr & 0xc)==0
# (adrp address, kind) — patch targets for the table move
REFS = [(0x7301038, "base"), (0x7301040, "end"), (0x7301054, "base"),
        (0x7301188, "base"), (0x7301230, "end")]
PANIC_REF = 0x71889C8            # x0 -> end; unpatched (panic-only consumer)
# walker loop anchors (structure identical to 16.6)
WALKER_SUB = 0x7301050           # sub x10,x10,x12   (16.6 0x72bb470)
WALKER_SUB_WORD = 0xCB0C014A
WALKER_LOOP = 0x7301060          # add x23,#0x18; cmp x23,x24; b.hs; ldr/cmp/b.lt/b.ge
WALKER_LOOP_WORDS = (0x910062F7, 0xEB1802FF, 0x54000102, 0xF94002EB, 0xEB0B015F,
                     0x54FFFF6B, 0xF94006EB, 0xEB0B015F, 0x54FFFF0A)

# saved-state offsets (unchanged vs 16.6 — the .S uses these)
STATE = dict(flavor32=0x14, pc32=0x44, cpsr32=0x48, pc64=0x108, cpsr64=0x110,
             regs=8, instr_slot_sp=0x24)


class RawKernel:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        if struct.unpack_from("<I", self.data, 0)[0] != 0xFEEDFACF:
            raise ValueError("not arm64 macho")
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
        tx = [s for s in self.secs if s[0] == "__TEXT_EXEC" and s[1] == "__text"]
        self.exec_lo, self.exec_hi = tx[0][2] - K, tx[0][2] - K + tx[0][3]

    def off(self, va):
        for seg, sect, svm, ssize, sfo in self.secs:
            if svm <= K | va < svm + ssize:
                return sfo + va - (svm - K)
        raise ValueError(hex(va))

    def read(self, va, size):
        return self.data[self.off(va):self.off(va) + size]

    def word(self, va):
        return struct.unpack_from("<I", self.data, self.off(va))[0]

    def rows(self):
        out = []
        for i in range(ENTRIES):
            s, e, r = struct.unpack("<3Q", self.read(TABLE + i * 0x18, 0x18))
            out.append((s, e, r))
        return out


def adrp_add_for(pc, rd, target):
    pages = (((target & ~0xFFF) - (pc & ~0xFFF)) >> 12) & 0x1FFFFF
    adrp = 0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5) | rd
    add = 0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd
    return adrp, add


def verify(path):
    k = RawKernel(path)
    res = {}

    def check(name, ok, detail=""):
        res[name] = (bool(ok), detail)

    # 1. table section
    cv = next((s for s in k.secs if s[1] == "__copyio_vectors"), None)
    check("table.section", cv is not None and cv[2] - K == TABLE and cv[3] == 0xF0,
          f"vm={cv[2]-K:#x} size={cv[3]:#x}" if cv else "absente")
    # 2. rows
    try:
        rows = k.rows()
        ok = all(TABLE + s < TABLE + e for s, e, _ in rows) and \
             all(k.exec_lo <= TABLE + s < k.exec_hi for s, _, _ in rows) and \
             all(k.exec_lo <= TABLE + r < k.exec_hi for _, _, r in rows) and \
             len(set(rows)) == ENTRIES
        check("table.rows", ok,
              f"10 rows, fenêtres {TABLE+rows[0][0]:#x}..{TABLE+rows[-1][1]:#x}, "
              f"2 recover points {TABLE+rows[0][2]:#x}/{TABLE+rows[9][2]:#x}")
    except Exception as e:
        check("table.rows", False, str(e))
    # 3. hook/back/done words
    check("hook.word", k.word(HOOK) == HOOK_WORD, f"{k.word(HOOK):#010x} (cmp w8,w20)")
    check("back.word", k.word(BACK) == BACK_WORD, f"{k.word(BACK):#010x} (b.ne +0x14)")
    check("done.word", k.word(DONE) == DONE_WORD, f"{k.word(DONE):#010x} (ldur x8,[x29,#-0x28])")
    # 4. magic + EL0 branch + string
    m1, m2 = k.word(MAGIC_AT), k.word(MAGIC_AT + 4)
    check("hook.magic", (m1 & 0xFFE0001F) == 0x52800014 and m2 == 0x72BCFFF4,
          f"w20 = {(((m2 >> 5) & 0xFFFF) << 16) | ((m1 >> 5) & 0xFFFF):#x}")
    ins = struct.unpack_from("<I", k.read(EL0_BRANCH, 4), 0)[0]
    tgt = EL0_BRANCH + ((ins >> 5) & 0x7FFFF) * 4 if (ins & 0xFF000000) == 0x54000000 else None
    check("hook.el0_branch", tgt == HOOK, f"b.eq -> {tgt:#x}")
    s = k.read(STRING, 54)
    check("hook.string", s.startswith(b"Undefined kernel instruction: pc=%p instr=%x @%s:%d"),
          s[:43].decode())
    # 5. walker structure
    check("walker.sub", k.word(WALKER_SUB) == WALKER_SUB_WORD, f"{k.word(WALKER_SUB):#010x}")
    lw = tuple(k.word(WALKER_LOOP + 4 * i) for i in range(9))
    check("walker.loop", lw == WALKER_LOOP_WORDS, "add/cmp/b.hs; ldr/cmp/b.lt; ldr/cmp/b.ge")
    # 6. refs
    for pc, kind in REFS:
        rd = (k.word(pc) & 0x1F)
        tgt = TABLE if kind == "base" else TABLE_END
        want = adrp_add_for(pc, rd, tgt)
        got = (k.word(pc), k.word(pc + 4))
        check(f"ref.{pc:#x}.{kind}", got == want, f"x{rd} -> {tgt:#x}")
    # 7. panic ref (documented, unpatched)
    got = (k.word(PANIC_REF), k.word(PANIC_REF + 4))
    check("ref.panic.unpatched", got == adrp_add_for(PANIC_REF, 0, TABLE_END),
          f"x0 -> end (équivalent 16.6 0x71687e8, non patché)")
    return res


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <kernel.22M84.j42d.raw>")
    res = verify(sys.argv[1])
    ok = sum(1 for v, _ in res.values() if v)
    for name, (good, detail) in res.items():
        print(f"{'OK  ' if good else 'FAIL'} {name:24s} {detail}")
    print(f"\n{ok}/{len(res)} checks OK")
    sys.exit(0 if ok == len(res) else 1)
