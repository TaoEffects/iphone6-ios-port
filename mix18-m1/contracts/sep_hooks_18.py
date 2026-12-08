#!/usr/bin/env python3
"""tvOS 18.6 22M84 (xnu-11417.140.69~6) SEP hooks contract — unslid addresses.

M1 mix18 — counterpart of patches/n56/ios16/impl/kc/sep_contract.py (20M73).
Covers the sep_endpoint / legacy_sep payload needs: SKS init+callback sites,
manager calls, mailbox wake hooks, GOT stubs, SKS/manager field offsets.

Method (all byte-anchored against kernel.22M84.j42d.raw):
 * IOLog line ids persist across builds: 16.6 wake logs 0x82090019 / irq
   0x82090020 / SKS callback 0x822800c8 — the SAME movz+movk pairs exist in
   22M84 (all 23 SKS 0x8228xxxx ids survive; +1 new).
 * semantic strings: 'sep-booted', 'AppleSEPManager', 'sep-endpoint,sks',
   'IODeviceTree:/chosen' — located in 22M84, adrp+add references resolved.
 * call-chain: SKS_INIT -> sks_enabled -> sks_manager; SKS_CALLBACK parses the
   reply (ldrb [x20,#1], 0xc8 log) — structure identical to 16.6.
 * GOT stubs (assert_wait/thread_block/thread_wakeup/LOG) paired positionally
   in the wake/irq bl sequences against the 16.6 wake/irq bl sequences.

Structural deltas 20M73 -> 22M84:
 * SKS init is SPLIT: 0x6600ccc (SKS_INIT: endpoint-field check + enabled +
   setup call, x1 = &sks->endpoint) and 0x6625714 (SKS_SETUP: manager, DT
   'sep-endpoint,sks', endpoint, buffers). The 16.6 payload hooks ONE init;
   for 18 the hook site is SKS_INIT (0x6600ccc) and the callback to register
   is SKS_CALLBACK (0x6600db0).
 * SKS object fields moved -0x10: endpoint 0x158->0x148, input 0x148->0x138,
   output 0x150->0x140 (reply inferred 0x150). Enabled flag 0x1bc->0x1d8.
 * Manager: transport 0x88 (unchanged, measured), wake byte 0x170->0x199,
   manager-cache field 0x140->0x130.
 * Vtable slots measured identical: register 0x490, workloop_add 0xa0,
   endpoint_start 0xb0, endpoint_input 0x100, endpoint_output 0x108.
   manager_endpoint/allocate (16.6: 0x550/0x558) live inside SKS_SETUP's
   helper 0x660be90 (outlined) — M2 re-derivation.
 * 18.6 SKS bodies are LLVM-outlined; alloc/buffer constants (0x4000/0x1000)
   are inside outlined thunks.

Partial (recorded, lower confidence — see RAPPORT-M1):
 * sks_input_bind_failed / sks_output_bind_failed: the 16.6 messages were
   rewritten in 18 ('Failed endpoint->setSendOOLBuffer()...' absent); the
   error paths are SKS_SETUP bind-failure branches — M2 via bl from 0x660be90.
 * sep_service_factory: candidate 0x65d9398 (called by the 'arts'/'artr'
   service getters at 0x65d9160/0x65d91e0 — the fourcc service registry).
 * sep_legacy_services: not yet byte-anchored (structure changed).

Self-test (stdlib only):
    python3 sep_hooks_18.py <kernel.22M84.j42d.raw>
"""
import struct
import sys
from types import MappingProxyType

BUILD = "22M84"

# Endpoint ids / services / wire constants — unchanged from the 16 contract
# (SEP mailbox hardware offsets and DT/DTREE semantics do not move).
ENDPOINTS = MappingProxyType(dict(log=1, arts=2, artr=3, sbio=8, scrd=10, sse=12, sks=0x12))
SERVICES = ("log", "artr", "arts", "scrd", "sse")
SERVICE_TAGS = MappingProxyType(dict(log=0x6C6F6720, artr=0x61727472, arts=0x61727473,
                                     scrd=0x73637264, sse=0x73736520, sbio=0x7362696F))
REQUEST_VERSION = 0
SKS_BUFFER_SIZE = 0x4000
SKS_ALIGNMENT = 0x1000

# ---- sites (unslid 22M84) -------------------------------------------------
SKS_INIT = 0xfffffff006600ccc          # lazy init: endpoint check -> enabled -> setup
SKS_SETUP = 0xfffffff006625714         # 18.6 split: manager -> DT endpoint -> buffers
SKS_CALLBACK = 0xfffffff006600db0      # reply parser (0xc8 log, ldrb [x20,#1])
CALLS = MappingProxyType(dict(
    sks_enabled=0xfffffff006600bb0, sks_manager=0xfffffff006622c30,
    sks_protocol=0xfffffff006600ebc,
    sks_input_bind_failed=None, sks_output_bind_failed=None,   # M2 (messages rewritten)
    sep_assert_wait=0xfffffff0065f8ad8, sep_thread_block=0xfffffff0065f8dcc,
    sep_thread_wakeup=0xfffffff0065f8e14, sep_service_factory=0xfffffff0065d9398))
HOOKS = MappingProxyType(dict(sep_legacy_wake=0xfffffff0065dacb8,
                              sep_legacy_irq=0xfffffff0065d8ac8,
                              sep_legacy_services=None))       # M2 (structure changed)
LOG = 0xfffffff0065f8cd0               # AppleSEPManager IOLog GOT stub

# ---- object fields (16.6 -> 22M84, measured) ------------------------------
FIELDS = MappingProxyType(dict(
    sks_input=0x138, sks_output=0x140, sks_endpoint=0x148, sks_reply=0x150,  # -0x10 vs 16.6
    sks_enabled_flag=0x1d8,               # 16.6: 0x1bc
    manager_transport=0x88,                # unchanged (measured in wake)
    manager_wake=0x199,                    # 16.6: 0x170 (stlrb byte in wake)
    manager_cache=0x130,                   # 16.6: 0x140 (sks_manager first read)
    transport_mmio=0x100, mailbox_status=0x1008, mailbox_send=0x1010,  # hw, unchanged
))
VTABLE = MappingProxyType(dict(
    manager_register=0x490, workloop_add=0xa0, endpoint_start=0xb0,
    endpoint_input=0x100, endpoint_output=0x108,       # measured identical to 16.6
    manager_endpoint=None, manager_allocate=None,       # inside 0x660be90 (M2)
    sks_workloop=None,                                  # M2
))
SKS_CLIENT_GLOBAL = 0xfffffff0065fca1c   # 16.6: 0xfffffff006681b84 (ipc.c global)

# ---- byte anchors (checked before any write) ------------------------------
STOCK = MappingProxyType({
    "SKS_INIT": bytes.fromhex("ff8302d1f85f06a9f65707a9f44f08a9"),
    "SKS_SETUP": bytes.fromhex("ff0304d1fc6f0aa9fa670ba9f85f0ca9"),
    "SKS_CALLBACK": bytes.fromhex("f657bda9f44f01a9fd7b02a9fd830091"),
    "sks_enabled": bytes.fromhex("ff4302d1f44f07a9fd7b08a9fd030291"),
    "sks_manager": bytes.fromhex("e1031eaafba4ff97fe0301aafd7b09a9"),
    "sks_protocol": bytes.fromhex("ff4303d1f85f09a9f6570aa9f44f0ba9"),
    "sep_legacy_wake": bytes.fromhex("2041b072010080d2020080d2030080d2"),
    "sep_legacy_irq": bytes.fromhex("ff4302d1fc6f03a9fa6704a9f85f05a9"),
})
# (address, word) structural anchors — field offsets, bl targets, log ids.
ANCHORS = MappingProxyType(dict(
    init_endpoint_field=(0xfffffff006600ce8, 0xF940A400),   # ldr x0,[x0,#0x148]
    init_bl_enabled=(0xfffffff006600d0c, 0x97FFFFA9),       # bl sks_enabled
    init_bl_setup=(0xfffffff006600d1c, 0x9400927E),         # bl SKS_SETUP
    callback_log_c8=(0xfffffff006600df0, 0x52801900),       # mov w0,#0xc8
    callback_logk=(0xfffffff006600df4, 0x72B04500),         # movk w0,#0x8228
    enabled_flag=(0xfffffff006600bd0, 0xB941DA88),          # ldr w8,[x20,#0x1d8]
    enabled_vtable=(0xfffffff006600be0, 0xF9408D08),        # ldr x8,[x8,#0x118]
    manager_cache=(0xfffffff006622c48, 0xF9409808),         # ldr x8,[x0,#0x130]
    wake_transport=(0xfffffff0065dacd8, 0xF94046B4),        # ldr x20,[x21,#0x88]
    wake_wakebyte=(0xfffffff0065dace8, 0x910666B5),          # add x21,x21,#0x199
    setup_dt_ref=(0xfffffff006625748, 0xB0FF99C0),           # adrp x0,'sep-endpoint,sks'
    irq_log20=(0xfffffff0065d8b80, 0x72B04120),             # movk w0,#0x8209 (id ..0020)
))


class RawKernel:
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
                self.segs.append((vm, vs, fo, fs))
            p += length

    def read(self, va, size):
        for vm, vs, fo, fs in self.segs:
            if vm <= va and va + size <= vm + fs:
                return self.data[fo + va - vm:fo + va - vm + size]
        raise ValueError(f"address not file-backed: {va:#x}+{size:#x}")


def verify(path):
    k = RawKernel(path)
    out = {}

    def check(name, fn):
        try:
            detail = fn()
            out[name] = (True, detail)
        except Exception as e:
            out[name] = (False, str(e))

    for name, addr in dict(SK_SITES).items():
        def fn(name=name, addr=addr):
            got = k.read(addr, 16)
            if got != STOCK[name]:
                raise ValueError(f"stock: {got.hex()}")
            return "STOCK ok"
        check(f"site.{name}", fn)
    for name, (addr, word) in ANCHORS.items():
        def fn(name=name, addr=addr, word=word):
            got = struct.unpack("<I", k.read(addr, 4))[0]
            if got != word:
                raise ValueError(f"anchor word {got:#x} != {word:#x}")
            return "anchor ok"
        check(f"anchor.{name}", fn)
    # GOT stubs: adrp xN/ldr x16,[xN]/br x16 triples.
    for name in ("sep_assert_wait", "sep_thread_block", "sep_thread_wakeup"):
        addr = CALLS[name]
        def fn(name=name, addr=addr):
            w1, w2, w3 = struct.unpack("<III", k.read(addr, 12))
            if not ((w1 & 0x9F000000) == 0x90000000 and (w2 & 0xFFC00000) == 0xF9400000
                    and w3 == 0xD61F0200):
                raise ValueError("not a GOT stub (adrp/ldr/br x16)")
            return "GOT stub ok"
        check(f"stub.{name}", fn)
    # Direct functions: prologue must open with a stack adjustment or stp pair
    # (sks_* are already STOCK-anchored via SK_SITES; this catches the rest).
    for name in ("sks_enabled", "sks_manager", "sks_protocol", "sep_service_factory"):
        addr = CALLS[name]
        def fn(name=name, addr=addr):
            w1, w2 = struct.unpack("<II", k.read(addr, 8))
            is_frame = ((w1 & 0xFF0003FF) == 0xD10003FF      # sub/add sp,sp,#imm
                        or (w1 & 0x7F8003FF) == 0x290003FD   # stp ...,x29
                        or (w1 & 0xFFE0FFE0) == 0xAA0003E0)  # mov xN,x30 (outlined thunk)
            if not is_frame:
                raise ValueError(f"no function prologue: {k.read(addr, 8).hex()}")
            return "function entry ok"
        check(f"direct.{name}", fn)
    for name, addr in CALLS.items():
        if addr is None:
            out[f"stub.{name}"] = (None, "M2: not re-derived (documented)")
    out["stub.sep_legacy_services"] = (None, "M2: structure changed (documented)")
    return out


SK_SITES = {"SKS_INIT": SKS_INIT, "SKS_SETUP": SKS_SETUP, "SKS_CALLBACK": SKS_CALLBACK,
            "sks_enabled": CALLS["sks_enabled"], "sks_manager": CALLS["sks_manager"],
            "sks_protocol": CALLS["sks_protocol"], "sep_legacy_wake": HOOKS["sep_legacy_wake"],
            "sep_legacy_irq": HOOKS["sep_legacy_irq"]}

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <kernel.22M84.j42d.raw>")
    results = verify(sys.argv[1])
    ok = sum(1 for v, _ in results.values() if v is True)
    known = sum(1 for v, _ in results.values() if v is not None)
    for name, (good, detail) in results.items():
        tag = "OK  " if good is True else ("TODO" if good is None else "FAIL")
        print(f"{tag} {name:28s} {detail}")
    print(f"\n{ok}/{known} checks OK (TODO = documented M2 items)")
    sys.exit(0 if ok == known else 1)
