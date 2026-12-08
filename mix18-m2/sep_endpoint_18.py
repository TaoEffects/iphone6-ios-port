#!/usr/bin/env python3
"""sep_endpoint_18 — applique la cave SEP (SKS init fix) au kernel 22M84.

Port M2 de patches/n56/ios16/impl/kc/sep_endpoint.py (20M73) — kernel-only.
Deltas 18 (cf contracts/sep_hooks_18.py, tout byte-anchored) :
  * init SPLIT : un seul hook = SKS_INIT 0x6600ccc (la cave réplique le
    travail de SKS_SETUP 0x6625714 : register/endpoints/buffers natifs) ;
  * 4 blocs d'échec (16.6 : 2) — input/output alloc ET bind ;
  * PAS de hook wake (fonction native 0x65dac88 MORTE, cf contrat) ni irq
    (le filtre natif pose déjà le wake byte) ni services (registry lazy) ;
  * callback = SKS_CALLBACK 0x6600db0, matérialisé adrp+add PC-relatif.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sep_hooks_18 as C  # noqa: E402  (contrat M1+M2, lecture seule)
import k18  # noqa: E402

S = 0xFFFFFFF000000000


def verify_stock(kernel):
    """Le site de hook doit être 100% stock avant toute écriture."""
    got = kernel.read(C.SKS_INIT, 16)
    if got != C.STOCK["SKS_INIT"]:
        raise ValueError(f"SKS_INIT not stock: {got.hex()}")
    for name in ("init_endpoint_field", "init_bl_enabled", "init_bl_setup",
                 "setup_register_slot", "setup_input_field", "setup_output_field",
                 "alloc_thunk_slot558", "fail_input_bind_movx28",
                 "fail_output_bind_release"):
        addr, word = C.ANCHORS[name]
        if kernel.word(addr) != word:
            raise ValueError(f"anchor drift: {name}")
    return True


def allocate(kernel, size, claims=()):
    """Cave dans le padding exécutable de __PLK_TEXT_EXEC (miroir sep_support.allocate).
    22M84 : sections fusionnées — UN seul __PLK_TEXT_EXEC (0x5be4000+0x1150000)."""
    for seg in kernel.exec_segs("__PLK_TEXT_EXEC"):
        base, blob = seg["vm"], bytes(kernel.data[seg["fo"]:seg["fo"] + seg["fs"]])
        i = 0
        while i < len(blob):
            if blob[i] == 0:
                j = i
                while j < len(blob) and blob[j] == 0:
                    j += 1
                a = (base + i + 15) & ~15
                b = base + j
                # un trou déjà partiellement occupé (cave précédente) est skippé
                # uniquement sur ses claims ; le préfixe zéro restant est réutilisable.
                cursor = a
                while cursor + size <= b:
                    if not any(cursor < hi and lo < cursor + size for lo, hi in claims):
                        return cursor
                    cursor += 16
                i = j
            else:
                i += 1
    raise ValueError(f"no unclaimed executable cave ({size:#x} bytes)")


def adapt(kernel, work, claims=None):
    """Retourne (data, report). kernel: k18.Kernel (data modifié in place)."""
    claims = list(claims or ())
    verify_stock(kernel)
    constants = {**C.FIELDS, **C.VTABLE}
    code, labels = k18.assemble_with_constants(
        Path(__file__).with_suffix(".S"), Path(work), constants)
    address = allocate(kernel, len(code), claims)
    # ---- relocations : stubs nop -> bl/b vers les fonctions natives 18
    for name in ("sks_enabled", "sks_manager", "sks_protocol",
                 "sks_input_alloc_failed", "sks_input_bind_failed",
                 "sks_output_alloc_failed", "sks_output_bind_failed",
                 "sep_assert_wait", "sep_thread_block", "sep_thread_wakeup",
                 "sep_service_factory"):
        k18.fix_call(code, labels, name, address, C.CALLS[name])
    # log : le cave init loggue via le stub IOLog du manager (comme 16.6)
    k18.fix_call(code, labels, "sep_stage_log", address, C.LOG)
    # dormants : irq resume / services resume restent NOP (pas de hook 18)
    for name in ("sep_irq_resume", "sep_services_resume"):
        at = labels[name]
        if struct.unpack_from("<I", code, at)[0] != 0xD503201F:
            raise ValueError(f"dormant stub not NOP: {name}")
    # ---- callback PC-relatif (adrp+add vers SKS_CALLBACK, pas de pointeur absolu)
    at = labels["sks_callback"]
    if code[at:at + 8] != struct.pack("<II", 0xD503201F, 0xD503201F):
        raise ValueError("SEP callback placeholders changed")
    pages = ((C.SKS_CALLBACK & ~0xFFF) - ((address + at) & ~0xFFF)) >> 12
    if not -(1 << 20) <= pages < (1 << 20):
        raise ValueError("SEP callback ADRP range")
    struct.pack_into("<II", code, at,
                     0x90000008 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5),
                     0x91000108 | ((C.SKS_CALLBACK & 0xFFF) << 10))
    # ---- tables de services : ABI contrat (4k/16k), publisher dormant
    import json
    for shift, key in ((12, "services_4k"), (14, "services_16k")):
        table = labels[key]
        expected = b"".join(C.service_record(n, shift) if hasattr(C, "service_record")
                            else _service_record(n, shift)
                            for n in (*C.SERVICES, "sbio"))
        if code[table:table + len(expected)] != expected:
            raise ValueError(f"SEP descriptor/contract mismatch: {key}")
    # ---- écriture cave + hook
    kernel.write(address, bytes(code))
    hook = C.SKS_INIT
    kernel.write(hook, struct.pack("<I", k18.branch(hook, address + labels["sks_init"])))
    (Path(work) / "sep-endpoint-18.bin").write_bytes(code)
    return kernel, dict(
        code=hex(address), code_size=len(code), init=hex(hook),
        callback=hex(C.SKS_CALLBACK),
        calls={n: hex(C.CALLS[n]) for n in C.CALLS},
        dormant=["sep_legacy_wake", "sep_legacy_irq", "sep_legacy_services"],
        labels={n: hex(address + off) for n, off in labels.items()},
        cave_claim=[address, address + len(code)],
    )


def _service_record(name, page_shift):
    """Descripteur SEPService natif : fourcc, endpoint, in min/max, out min/max.
    (duplique sep_contract.service_record 16 — le contrat 18 n'a pas la fn)."""
    pages = 4 if page_shift == 12 else 1
    limits = {"log": (0, 0, 0, pages), "arts": (pages,) * 4,
              "artr": (pages,) * 4, "scrd": (1,) * 4, "sse": (1,) * 4,
              "sbio": (0, 0x4B if page_shift == 12 else 0x13,
                       0, 0x4B if page_shift == 12 else 0x13)}
    return struct.pack("<IB4B3x", C.SERVICE_TAGS[name], C.ENDPOINTS[name], *limits[name])


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel")
    ap.add_argument("work")
    args = ap.parse_args()
    k = k18.Kernel(args.kernel)
    _, report = adapt(k, args.work)
    import json
    print(json.dumps(report, indent=1))
