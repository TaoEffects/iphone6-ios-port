#!/usr/bin/env python3
"""build18 — chaîne M2 du kernel mix 18 (22M84 j42d).

Ordre (miroir ports.py 16, kernel-only) :
  boot_volumes → sep_endpoint → sks_rpc → lse_emul → sandbox_graft
puis recompression IM4P (complzss — 22M84 N'EST PAS bvx2, vérifié M2) :
  mkcomplzss → append_watchtower → img4 -R rkrn (outillé côté refract).

strip_tv : le PEELING physique est M3 (2 refs code contestées à traiter +
règle du walk kalloc xnu24 à re-dériver, cf RAPPORT-M2 §strip) ; la sélection
9 cibles est vérifiée M1. build18 vérifie la sélection (OSBundleLibraries)
via strip_tv_18 et échoue si un dépendant apparaît.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k18  # noqa: E402

S = 0xFFFFFFF000000000
ROOT = HERE.parent                       # mix18/
KERNEL = ROOT / "kernels" / "kernel.22M84.j42d.raw"
IM4P = ROOT / "kernels" / "kc.22M84.j42d.im4p"
WORK = ROOT / "m2" / "build"


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    k = k18.Kernel(KERNEL)
    claims = []
    reports = {}

    import boot_volumes_18
    k, reports["boot_volumes"] = boot_volumes_18.adapt(k, WORK, claims)
    claims.append((int(reports["boot_volumes"]["cave"], 16),
                   int(reports["boot_volumes"]["cave"], 16) + 96))

    import sep_endpoint_18
    k, reports["sep_endpoint"] = sep_endpoint_18.adapt(k, WORK, claims)
    claims.append(tuple(reports["sep_endpoint"]["cave_claim"]))

    import sks_rpc_18
    k, reports["sks_rpc"] = sks_rpc_18.adapt(k, WORK, claims)
    claims.append(tuple(int(x, 16) for x in reports["sks_rpc"]["cave_claim"]))

    import lse_emul_18
    k, reports["lse_emul"] = lse_emul_18.adapt(k, WORK, claims)
    claims.append(tuple(int(x, 16) for x in reports["lse_emul"]["cave_claim"]))

    import sandbox_18_graft
    k, reports["sandbox"] = sandbox_18_graft.adapt(k, WORK, claims)

    # strip_tv : sélection + garde OSBundleLibraries (peeling physique = M3)
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tools"))
    from prelink_info import parse  # noqa: E402
    info = parse(bytes(k.data))
    REMOVE = {"com.apple.driver.AppleANXDPTX", "com.apple.iokit.IODisplayPortFamily",
              "com.apple.driver.AppleSTDP2700", "com.apple.driver.AppleTVIR",
              "com.apple.driver.AppleBluetoothRemote", "com.apple.driver.AppleHSICEthernet",
              "com.apple.driver.AppleExternalPowerMonitor", "com.apple.driver.TiSerialFlasherIOCtrl",
              "com.apple.plugin.IOgPTPPlugin"}
    libs = set()
    for i in info.values():
        libs |= set(i.get("libs", {}))
    hits = sorted(libs & REMOVE)
    if hits:
        raise ValueError(f"dépendants de kexts REMOVE apparus: {hits}")
    reports["strip_tv"] = dict(peeling="M3 (2 refs code contestées + walk kalloc xnu24)",
                               selection=len(REMOVE), dependents=0)

    out = WORK / "kernel.22M84.patched.raw"
    out.write_bytes(bytes(k.data))
    reports["output_kernel"] = str(out)
    (WORK / "build18.report.json").write_text(json.dumps(reports, indent=1, default=str) + "\n")

    # ---- recompression complzss + watchtower (img4 -R côté refract, cf rapport)
    refract = Path.home() / "Documents/iphone6-chantier/repos/refract"
    mk = WORK / "mkcomplzss"
    if not mk.exists():
        subprocess.run(["cc", "-O2", "-I", str(refract / "tools" / "img4lib"),
                        str(refract / "patches/lib/kcpack/mkcomplzss.c"),
                        str(refract / "tools/img4lib/lzss.c"), "-o", str(mk)], check=True)
    subprocess.run([str(mk), str(out), str(WORK / "kc.lzss")], check=True)
    subprocess.run([sys.executable, str(refract / "patches/lib/kcpack/append_watchtower.py"),
                    str(IM4P), str(WORK / "kc.lzss"), str(WORK / "kc.full.lzss")], check=True)
    # roundtrip : décompression == sortie (via tools/lzss.py du chantier)
    sys.path.insert(0, str(ROOT / "tools"))
    from lzss import decompress  # noqa: E402
    payload = (WORK / "kc.full.lzss").read_bytes()
    assert payload[:8] == b"complzss", payload[:8]
    raw2 = decompress((WORK / "kc.lzss").read_bytes())
    if bytes(raw2) != out.read_bytes():
        raise ValueError("roundtrip complzss KO")
    reports["im4p"] = dict(format="complzss (PAS bvx2)", lzss=str(WORK / "kc.lzss"),
                          full=str(WORK / "kc.full.lzss"),
                          roundtrip="OK",
                          sign="img4 -R rkrn côté refract (commande documentée RAPPORT-M2)")
    (WORK / "build18.report.json").write_text(json.dumps(reports, indent=1, default=str) + "\n")
    print(json.dumps({kk: (vv if not isinstance(vv, dict) else "…")
                      for kk, vv in reports.items()}, indent=1, default=str))
    print(f"\nkernel patché : {out}")
    print(f"complzss      : {WORK / 'kc.full.lzss'}")


if __name__ == "__main__":
    main()
