#!/usr/bin/env python3
"""tvOS 18.6 22M84 (xnu-11417.140.69~6) AppleSEPKeyStore SKS contract — unslid addresses.

M1 mix18 (FrankeniOS 18) — counterpart of patches/n56/ios16/impl/kc/sks_contract.py (20M73).

All 11 contract-16 functions exist recompiled in Darwin 24.6. Unlike 20M73, the
22M84 SKS bodies are LLVM-outlined: most encoder entries are thunk-form
(`mov x8,x30; bl <alloc-thunk>; mov x30,x8; stp x29,x30,[sp,#N]; add x29,sp,#N`)
and bodies are shrunken (repetitive marshalling extracted into outlined helpers).

Identification evidence per function (recorded, byte-anchored):
  * SELECTOR: each encoder embeds `mov w1,#<op>` + blr at a recorded site/word.
    backup_rewrap_v1 now sends wire op 32 (0x20) instead of 16's op 31 — Apple
    bumped the backup-rewrap request format between 18.2.1 and 18.6 (also true in
    the 22H390 ipad7c kernel of the userspace target). v0 body still sends 31.
  * CALLS: bl sites into each entry (word-anchored); counts match 16.6 exactly
    (file_op_v1: 2 callers, sks61_v1: 2, file_wrap/file_op_v2: 1, ...).
  * ABI: caller-argument patterns byte-matched to the 16.6 call sites
    (backup v0: `mov x1,#0; mov w6,#0x1c` | v1: `mov w8,#0x1c` + x6/x7 tail |
     media_create v0: `mov w2,#1; mov x5,#0; mov x6,#0` | media_unwrap v0:
     `mov w2,#1; mov x7,#0`) — the v0/v1 pairing of same-selector pairs follows
    the 16.6 ipc.c layer, not mnemonic ratios (which the outliner distorts).
  * ORDER: cluster order identical to 16.6/22K160.
  * CROSS: 22H390 (iPad 7 kernel, same xnu-11417.140.69 family) mirrors frames,
    forms, selectors and even IOLog ids of the 22M84 cluster (same source gen).

RPC external-method table: 73 (16.6 @ 0xfffffff006ece180) -> 82 entries
(22M84 @ 0xfffffff006eb4188; 22K160 @ 0xfffffff006eb4a88; 22H390 @ 0xfffffff006f08b60).
In-cluster 18.x-only encoders observed (not in the 16 contract): ops 32 (modern
backup), 34-40, 47, 51 — part of the 73->82 growth.

Self-test (stdlib only, byte-exact):
    python3 sks_contract_18.py <kernel.22M84.j42d.raw>
"""
import struct
import sys
from types import MappingProxyType

BUILD = "22M84"

# Native SKS wire operations (SEP request selectors; 16.6 contract values hold
# for v0/native paths in 22M84 — except the modern backup path, see MODERN note).
RPC_OPERATIONS = MappingProxyType(dict(file_op=9, file_wrap=15, file_unwrap=16,
                                       backup_rewrap=31, media_create=49,
                                       media_unwrap=50, sks61_cookie=61))

# AppleSEPKeyStore UserClient external-method table (pointers in __DATA_CONST).
RPC_TABLE = MappingProxyType(dict(address=0xfffffff006eb4188, count=82,
                                  build16_address=0xfffffff006ece180, build16_count=73))

# Modern encoder entries (hook sites for sks_rpc wrappers). backup_rewrap_v1 sends
# op 32 in 18.6 (16.6 sent 31) — wrapper arg conversion must be re-derived (M2).
MODERN = MappingProxyType(dict(
    file_op_v1=0xfffffff006626be4, file_op_v2=0xfffffff006626d94,
    file_wrap_v3=0xfffffff006627124, file_unwrap_v2=0xfffffff00662736c,
    backup_rewrap_v1=0xfffffff006627ff0, media_create_v1=0xfffffff006628c50,
    media_unwrap_v1=0xfffffff006628fc4, sks61_v1=0xfffffff006629244))

# Native 12-compatible v0 bodies present in 22M84 (None = still absent, donor from 19H422).
V0 = MappingProxyType(dict(media_create=0xfffffff006628a4c,
                           media_unwrap=0xfffffff006628e30,
                           backup_rewrap=0xfffffff006627eec,
                           file_op=None, file_wrap=None, file_unwrap=None, sks61=None))

# File-op v0 bodies absent (as in 20M73): copied from the 19H422 j96 donor. (start, end).
V0_DONOR = MappingProxyType(dict(file_op=(0xfffffff0065f966c, 0xfffffff0065f9898),
                                 file_wrap=(0xfffffff0065fa2ec, 0xfffffff0065fa4bc),
                                 sks61=(0xfffffff0065ffa6c, 0xfffffff0065ffbd0),
                                 file_unwrap=(0xfffffff0065fa8d8, 0xfffffff0065fab9c)))

# donor_map alignment pairs: (19H422 modern window, 22M84 modern window).
# NOTE (M2 risk): 22M84 windows are outlined — some externals (memcpy-class bl)
# now live in outlined thunks outside the window, so the reference sequences are
# shorter; adrp/data refs survive. donor_map votes will be sparser than in 16.
ALIGN = (((0xfffffff0065f9898, 0xfffffff0065f9ac8), (0xfffffff006626be4, 0xfffffff006626d94)),  # file_op v1
         ((0xfffffff0065f9ac8, 0xfffffff0065f9da0), (0xfffffff006626d94, 0xfffffff00662701c)),  # file_op v2
         ((0xfffffff0065fae6c, 0xfffffff0065fb200), (0xfffffff00662736c, 0xfffffff00662797c)),  # file_unwrap v2
         ((0xfffffff0065fa6a8, 0xfffffff0065fa8d8), (0xfffffff006627124, 0xfffffff00662736c)),   # file_wrap v2 -> v3 merged
         ((0xfffffff0065ffbd0, 0xfffffff0065ffd4c), (0xfffffff006629244, 0xfffffff006629324)))  # SKS61 v1

# Function spans (entry, next entry) for all 11 cluster functions.
SPAN = MappingProxyType(dict(
    file_op_v1=(0xfffffff006626be4, 0xfffffff006626d94),
    file_op_v2=(0xfffffff006626d94, 0xfffffff00662701c),
    file_wrap_v3=(0xfffffff006627124, 0xfffffff00662736c),
    file_unwrap_v2=(0xfffffff00662736c, 0xfffffff00662797c),
    backup_rewrap_v0=(0xfffffff006627eec, 0xfffffff006627ff0),
    backup_rewrap_v1=(0xfffffff006627ff0, 0xfffffff00662826c),
    media_create_v0=(0xfffffff006628a4c, 0xfffffff006628c50),
    media_create_v1=(0xfffffff006628c50, 0xfffffff006628e30),
    media_unwrap_v0=(0xfffffff006628e30, 0xfffffff006628fc4),
    media_unwrap_v1=(0xfffffff006628fc4, 0xfffffff006629158),
    sks61_v1=(0xfffffff006629244, 0xfffffff006629324)))

CLUSTER = (0xfffffff006626be4, 0xfffffff006629324)          # first entry .. past last
SKS_TEXT_EXEC = (0xfffffff0065f9000, 0xfffffff00662d490)    # AppleSEPKeyStore __TEXT_EXEC

# First 16 stock bytes of each hook site in the 22M84 input (checked before any write).
STOCK = MappingProxyType({
    "file_op_v1": bytes.fromhex("e8031eaa90d1ff97fe0308aafd7b18a9"),
    "file_op_v2": bytes.fromhex("e8031eaab8d1ff97fe0308aafd7b19a9"),
    "file_wrap_v3": bytes.fromhex("ff8307d1fc6f18a9fa6719a9f85f1aa9"),
    "file_unwrap_v2": bytes.fromhex("ffc306d1fc6f15a9fa6716a9f85f17a9"),
    "backup_rewrap_v1": bytes.fromhex("e8031eaa8dccff97fe0308aafd7b18a9"),
    "media_create_v1": bytes.fromhex("e8031eaa6ac9ff97fe0308aafd7b17a9"),
    "media_unwrap_v1": bytes.fromhex("e8031eaa8dc8ff97fe0308aafd7b17a9"),
    "sks61_v1": bytes.fromhex("e8031eaac3c7ff97fe0308aafd7b15a9"),
})
V0_STOCK = MappingProxyType({
    "media_create": bytes.fromhex("e8031eaaebc9ff97fe0308aafd7b17a9"),
    "media_unwrap": bytes.fromhex("e8031eaad9c8ff97fe0308aafd7b16a9"),
    "backup_rewrap": bytes.fromhex("e8031eaaaaccff97fe0308aafd7b16a9"),
})

# Byte anchors: `movz w1,#<op>` site -> (word, selector). blr follows within 16 insns.
SELECTOR = MappingProxyType(dict(
    file_op_v1=(0xfffffff006626cf0, 0x52800121, 9),
    file_op_v2=(0xfffffff006626f34, 0x52800121, 9),
    file_wrap_v3=(0xfffffff0066272d4, 0x528001e1, 15),
    file_unwrap_v2=(0xfffffff006627588, 0x52800201, 16),
    backup_rewrap_v0=(0xfffffff006627f7c, 0x528003e1, 31),
    backup_rewrap_v1a=(0xfffffff0066281e4, 0x52800401, 32),   # modern backup -> op 32 (18.6)
    backup_rewrap_v1b=(0xfffffff00662820c, 0x52800401, 32),
    media_create_v0=(0xfffffff006628b5c, 0x52800621, 49),
    media_create_v1=(0xfffffff006628d50, 0x52800621, 49),
    media_unwrap_v0=(0xfffffff006628f18, 0x52800641, 50),
    media_unwrap_v1=(0xfffffff0066290b8, 0x52800641, 50),
    sks61_v1=(0xfffffff0066292b8, 0x528007a1, 61)))

# bl sites into the entries (word-anchored). Counts mirror 16.6 exactly.
CALLS = MappingProxyType(dict(
    file_op_v1=((0xfffffff0065ffa60, 0x94009c61), (0xfffffff0065ffb04, 0x94009c38)),
    file_op_v2=((0xfffffff0065ffa0c, 0x94009ce2),),
    file_wrap_v3=((0xfffffff006621420, 0x94001741),),
    file_unwrap_v2=((0xfffffff0065ff790, 0x94009ef7), (0xfffffff0066215d4, 0x94001766)),
    backup_rewrap_v0=((0xfffffff0065ff824, 0x9400a1b2),),
    backup_rewrap_v1=((0xfffffff006621f54, 0x94001827),),
    media_create_v0=((0xfffffff006620dc0, 0x94001f23),),
    media_create_v1=((0xfffffff0066239ac, 0x940014a9),),
    media_unwrap_v0=((0xfffffff006620e44, 0x94001ffb),),
    media_unwrap_v1=((0xfffffff006623a4c, 0x9400155e),),
    sks61_v1=((0xfffffff0066065e0, 0x94008b19), (0xfffffff006622410, 0x94001b8d))))

# Caller-ABI anchors (bytes ending at the bl): the 16.6 ipc.c argument shapes.
ABI = MappingProxyType(dict(
    backup_rewrap_v0=(0xfffffff0065ff824, bytes.fromhex("e20318aae30317aae40316aae50315aa86038052e70314aa")),
    backup_rewrap_v1=(0xfffffff006621f54, bytes.fromhex("c0fefff000702891e80300b9c4a7ff97e60314aae70313aa")),
    media_create_v0=(0xfffffff006620dc0, bytes.fromhex("e30313aa050080d2060080d2")),
    media_unwrap_v0=(0xfffffff006620e44, bytes.fromhex("22008052e50313aa070080d2")),
))

# 22H390 (iPadOS 18.7.12 ipad7c, xnu-11417.140.69.706.66~1) mirror of the cluster.
CROSS_22H390 = MappingProxyType(dict(
    file_op_v1=0xfffffff0066054c8, file_op_v2=0xfffffff006605678,
    file_wrap_v3=0xfffffff006605a08, file_unwrap_v2=0xfffffff006605c50,
    backup_rewrap_v0=0xfffffff0066067d0, backup_rewrap_v1=0xfffffff0066068d4,
    media_create_v0=0xfffffff006607330, media_create_v1=0xfffffff006607534,
    media_unwrap_v0=0xfffffff006607714, media_unwrap_v1=0xfffffff0066078a8,
    sks61_v1=0xfffffff006607c30, rpc_table=0xfffffff006f08b60))


# ------------------------------------------------------------------ raw Mach-O reader

class RawKernel:
    """Minimal unslid Mach-O reader (stdlib only): segments + file offsets."""

    def __init__(self, path):
        self.data = open(path, "rb").read()
        if struct.unpack_from("<I", self.data, 0)[0] != 0xFEEDFACF:
            raise ValueError("not a 64-bit Mach-O kernelcache")
        n, size = struct.unpack_from("<II", self.data, 16)
        p = 32
        self.segs = []
        for _ in range(n):
            cmd, length = struct.unpack_from("<II", self.data, p)
            if cmd == 0x19:
                vm, vs, fo, fs = struct.unpack_from("<QQQQ", self.data, p + 24)
                self.segs.append((vm, vs, fo, fs, self.data[p + 8:p + 24].rstrip(b"\0").decode()))
            p += length

    def read(self, va, size):
        for vm, vs, fo, fs, name in self.segs:
            if vm <= va and va + size <= vm + fs:
                return self.data[fo + va - vm:fo + va - vm + size]
        raise ValueError(f"address not file-backed: {va:#x}+{size:#x}")


# ------------------------------------------------------------------ verification

def verify(path):
    """Byte-exact self-test against the 22M84 kernel. Returns {name: (ok, detail)}."""
    k = RawKernel(path)
    out = {}

    def check(name, fn):
        try:
            detail = fn()
            out[name] = (True, detail)
        except Exception as e:
            out[name] = (False, str(e))

    for name, addr in MODERN.items():
        def fn(name=name, addr=addr):
            got = k.read(addr, 16)
            if got != STOCK[name]:
                raise ValueError(f"stock mismatch: {got.hex()} != {STOCK[name].hex()}")
            w = struct.unpack("<I", got[:4])[0]
            if w != 0xAA1E03E8 and (w & 0xFFC003FF) != 0xD10003FF:
                raise ValueError("entry is neither thunk-form nor sub-sp")
            return "STOCK ok"
        check(f"modern.{name}", fn)
    for name, addr in V0.items():
        if addr is None:
            continue
        def fn(name=name, addr=addr):
            got = k.read(addr, 16)
            if got != V0_STOCK[name]:
                raise ValueError(f"v0 stock mismatch: {got.hex()}")
            return "V0 stock ok"
        check(f"v0.{name}", fn)
    for name, (site, word, sel) in SELECTOR.items():
        def fn(name=name, site=site, word=word, sel=sel):
            got = struct.unpack("<I", k.read(site, 4))[0]
            if got != word:
                raise ValueError(f"selector word {got:#x} != {word:#x}")
            # blr within the next 16 words
            window = k.read(site + 4, 64)
            if not any(struct.unpack_from("<I", window, i)[0] & 0xFFFFFC1F == 0xD63F0000
                       for i in range(0, len(window) - 3, 4)):
                raise ValueError("no blr within 16 insns")
            return f"movz w1,#{sel} + blr ok"
        check(f"selector.{name}", fn)
    for name, sites in CALLS.items():
        def fn(name=name, sites=sites):
            entry = MODERN.get(name) or V0.get(name) or V0.get(name[:-3] if name.endswith("_v0") else name)
            for site, word in sites:
                got = struct.unpack("<I", k.read(site, 4))[0]
                if got != word:
                    raise ValueError(f"call word @ {site:#x}: {got:#x} != {word:#x}")
                imm = got & 0x3FFFFFF
                target = site + (imm - (1 << 26) if imm >> 25 else imm) * 4
                if target != entry:
                    raise ValueError(f"call target {target:#x} != entry {entry:#x}")
            return f"{len(sites)} caller(s), targets ok"
        check(f"calls.{name}", fn)
    for name, (site, blob) in ABI.items():
        def fn(name=name, site=site, blob=blob):
            got = k.read(site - len(blob), len(blob))
            if got != blob:
                raise ValueError(f"caller ABI mismatch: {got.hex()} != {blob.hex()}")
            return "caller ABI matches 16.6 shape"
        check(f"abi.{name}", fn)

    def rpc_fn():
        lo, hi = SKS_TEXT_EXEC
        for i in range(RPC_TABLE["count"]):
            v, = struct.unpack("<Q", k.read(RPC_TABLE["address"] + 8 * i, 8))
            if not lo <= v < hi:
                raise ValueError(f"table[{i}] = {v:#x} outside SKS __TEXT_EXEC")
        return f"{RPC_TABLE['count']} entries, all in SKS __TEXT_EXEC"
    check("rpc_table", rpc_fn)
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <kernel.22M84.j42d.raw>")
    results = verify(sys.argv[1])
    ok = sum(1 for v, _ in results.values() if v)
    for name, (good, detail) in results.items():
        print(f"{'OK ' if good else 'FAIL'} {name:24s} {detail}")
    print(f"\n{ok}/{len(results)} checks OK")
    sys.exit(0 if ok == len(results) else 1)
