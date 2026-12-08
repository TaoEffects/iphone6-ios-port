#!/usr/bin/env python3
"""scan_dylib_dir.py — scan PAC en masse d'un répertoire de dylibs extraites du dyld cache.

Pour chaque fichier :
  - vérifie le magic Mach-O 64 (0xFEEDFACF) + cputype ARM64 + cpusubtype (0=arm64 ALL,
    2=arm64e) — preuve de slice, pas juste le filename ;
  - scanne les segments exécutables (méthode outils/scan_pac.py, table d'encodages
    dérivée clang, validée 1:1 sur iOS 17.7) ;
  - classe chaque mnémonique PAC : HINT (NOP-sûr ARMv8.0) vs TRAP (UNDEFINED ARMv8.0).

Sorties :
  - TSV : subtype<TAB>mots<TAB>pac<TAB>hint<TAB>trap<TAB>path
  - JSON par fichier (détail mnémoniques) si --json out.json
  - Résumé agrégé sur stdout.

Usage: scan_dylib_dir.py <dir> <out.tsv> [--json out.json]
"""
import json
import os
import struct
import sys

OUTILS = os.path.expanduser("~/Documents/iphone6-chantier/outils")
sys.path.insert(0, OUTILS)
import scan_pac  # noqa: E402  (méthode validée preuves-pac-ios17, inchangée)

CPUSUBTYPE = {0: "arm64", 2: "arm64e"}


def macho_meta(data):
    if len(data) < 16 or struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        return None
    cputype, cpusub = struct.unpack_from("<II", data, 4)
    filetype = struct.unpack_from("<I", data, 12)[0]
    return cputype, cpusub, filetype


def main():
    d = sys.argv[1]
    tsv = sys.argv[2]
    json_out = None
    if "--json" in sys.argv:
        json_out = sys.argv[sys.argv.index("--json") + 1]

    rows, details = [], {}
    agg = dict(files=0, arm64=0, arm64e=0, autre=0, mots=0, pac=0, hint=0, trap=0)
    mnemo_agg = {}
    for root, _, files in os.walk(d):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, d)
            try:
                data = open(p, "rb").read()
            except Exception as e:
                print(f"# ERREUR lecture {rel}: {e}", file=sys.stderr)
                continue
            meta = macho_meta(data)
            if not meta or meta[0] != 0x0100000C:
                agg["autre"] += 1
                rows.append(("NON-MACH-O", 0, 0, 0, 0, rel))
                continue
            cputype, cpusub, filetype = meta
            slice_name = CPUSUBTYPE.get(cpusub, hex(cpusub))
            try:
                counts, total = scan_pac.scan(p)
            except Exception as e:
                print(f"# ERREUR scan {rel}: {e}", file=sys.stderr)
                continue
            pac = sum(counts.values())
            hint = sum(v for k, v in counts.items() if k in scan_pac.HINT_SAFE)
            trap = pac - hint
            rows.append((slice_name, total, pac, hint, trap, rel))
            details[rel] = dict(slice=slice_name, subtype=cpusub, filetype=filetype,
                                words=total, pac=pac, hint=hint, trap=trap,
                                mnemoniques=counts)
            agg["files"] += 1
            agg[slice_name if slice_name in ("arm64", "arm64e") else "autre"] += 1
            agg["mots"] += total
            agg["pac"] += pac
            agg["hint"] += hint
            agg["trap"] += trap
            for k, v in counts.items():
                mnemo_agg[k] = mnemo_agg.get(k, 0) + v

    with open(tsv, "w") as f:
        f.write("slice\tmots\tpac\thint\ttrap\tpath\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")
    if json_out:
        json.dump(dict(agg=agg, mnemos=mnemo_agg, files=details),
                  open(json_out, "w"), indent=1, sort_keys=True)
    print(json.dumps(dict(agg, mnemoniques=mnemo_agg), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
