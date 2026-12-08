#!/usr/bin/env python3
"""scan_rootfs_binaries.py — scan PAC exhaustif des exécutables Mach-O d'un volume monté.

Marche tout le volume, ne retient que les fichiers dont le magic est Mach-O 64
(thin FEEDFACF) ou FAT (CAFEBABE) avec une slice ARM64. Pour chaque binaire :
  - si FAT : lipo -thin arm64 (et -thin arm64e si présente) → scan séparé ;
  - si thin : scan direct (le cpusubtype dit la slice).
Scan = outils/scan_pac.py (méthode validée preuves-pac-ios17), classification
hint/TRAP + slice vérifiée par cpusubtype (0=arm64, 2|0x80000000=arm64e).

Usage: scan_rootfs_binaries.py <volume> <out.tsv> [--json out.json] [--tmp DIR]
"""
import json
import os
import struct
import subprocess
import sys

OUTILS = os.path.expanduser("~/Documents/iphone6-chantier/outils")
sys.path.insert(0, OUTILS)
import scan_pac  # noqa: E402

THIN_MAGIC = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE          # lu big-endian
FAT_MAGIC_LE = 0xBEBAFECA       # lu little-endian


def fat_slices(data):
    """[(cputype, cpusubtype, offset, size)] d'un fat binaire."""
    n = struct.unpack_from(">I", data, 4)[0]
    out = []
    for i in range(n):
        base = 8 + 20 * i
        cputype, cpusub = struct.unpack_from(">II", data, base)
        off, size = struct.unpack_from(">II", data, base + 8)
        out.append((cputype, cpusub, off, size))
    return out


def scan_bytes(data, tag, rows, details):
    if struct.unpack_from("<I", data, 0)[0] != THIN_MAGIC:
        return False
    cputype, cpusub = struct.unpack_from("<II", data, 4)
    filetype = struct.unpack_from("<I", data, 12)[0]
    if cputype != 0x0100000C:
        return False
    tmp = os.path.join(TMP, "cur_macho")
    open(tmp, "wb").write(data)
    counts, total = scan_pac.scan(tmp)
    pac = sum(counts.values())
    hint = sum(v for k, v in counts.items() if k in scan_pac.HINT_SAFE)
    slice_name = "arm64" if (cpusub & 0xFFFFFF) == 0 else (
        "arm64e" if (cpusub & 0xFFFFFF) == 2 else hex(cpusub))
    rows.append((slice_name, cpusub, filetype, total, pac, hint, pac - hint, tag))
    details[tag] = dict(slice=slice_name, subtype=cpusub, filetype=filetype,
                        words=total, pac=pac, hint=hint, trap=pac - hint,
                        mnemoniques=counts)
    return True


def main():
    global TMP
    vol, tsv = sys.argv[1], sys.argv[2]
    json_out = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    TMP = sys.argv[sys.argv.index("--tmp") + 1] if "--tmp" in sys.argv else "/tmp/pacscan_bin"
    os.makedirs(TMP, exist_ok=True)

    rows, details = [], {}
    macho_found = 0
    for root, dirs, files in os.walk(vol):
        for name in files:
            p = os.path.join(root, name)
            try:
                with open(p, "rb") as f:
                    data = f.read(4096)
            except Exception:
                continue
            if len(data) < 32:
                continue
            w0 = struct.unpack_from("<I", data, 0)[0]
            rel = os.path.relpath(p, vol)
            if w0 == THIN_MAGIC:
                with open(p, "rb") as f:
                    full = f.read()
                if scan_bytes(full, rel, rows, details):
                    macho_found += 1
            elif w0 == FAT_MAGIC_LE or w0 == 0xBEBAFEBE:
                with open(p, "rb") as f:
                    full = f.read()
                macho_found += 1
                for cputype, cpusub, off, size in fat_slices(full):
                    if cputype != 0x0100000C:
                        continue
                    sub = "arm64" if (cpusub & 0xFFFFFF) == 0 else (
                        "arm64e" if (cpusub & 0xFFFFFF) == 2 else hex(cpusub))
                    scan_bytes(full[off:off + size], f"{rel}::{sub}", rows, details)

    with open(tsv, "w") as f:
        f.write("slice\tsubtype\tfiletype\tmots\tpac\thint\ttrap\tpath\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    if json_out:
        json.dump(details, open(json_out, "w"), indent=1, sort_keys=True)
    agg = dict(binaires=macho_found, slices=len(rows),
               mots=sum(r[3] for r in rows), pac=sum(r[4] for r in rows),
               hint=sum(r[5] for r in rows), trap=sum(r[6] for r in rows))
    par_slice = {}
    for r in rows:
        d = par_slice.setdefault(r[0], dict(fichiers=0, mots=0, pac=0, hint=0, trap=0))
        d["fichiers"] += 1
        d["mots"] += r[3]
        d["pac"] += r[4]
        d["hint"] += r[5]
        d["trap"] += r[6]
    print(json.dumps(dict(agg, par_slice=par_slice), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
