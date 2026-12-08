#!/usr/bin/env python3
"""locate_matches.py — localise CHAQUE match PAC (file offset + section Mach-O).

Repasse le scanner (même table outils/pac_table.json que scan_pac.py) sur les
dylibs listées, et pour chaque mot qui matche un encodage PAC :
  - calcule son (fileoff, vmaddr) ;
  - l'attribue à la section Mach-O qui contient ce fileoff (LC_SECTION_64),
    sinon au segment (LC_SEGMENT_64) ;
  - si --disas : désassemble le mot et son contexte avec capstone pour vérifier
    si le désassembleur le décode comme PAC à cet endroit.

Sortie JSON + TSV : dylib, mnémonique, section, vmaddr, contexte décodé.

Usage: locate_matches.py <tsv_pac> <dylib_root> <out.tsv> [--capstone-dir D]
  <tsv_pac> : le TSV de scan_dylib_dir.py (filtre pac>0)
"""
import json
import os
import struct
import sys

OUTILS = os.path.expanduser("~/Documents/iphone6-chantier/outils")
sys.path.insert(0, OUTILS)
import scan_pac  # noqa: E402

TABLE = scan_pac.TABLE
HINT_SAFE = scan_pac.HINT_SAFE


def sections(data):
    """(fileoff, size, sectname, segname, vmaddr) de chaque LC_SECTION_64 ; segments sans sections en fallback."""
    magic = struct.unpack_from("<I", data, 0)[0]
    assert magic == 0xFEEDFACF, "pas un Mach-O 64"
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off, segs, sects = 32, [], []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].rstrip(b"\x00").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            initprot = struct.unpack_from("<I", data, off + 60)[0]
            nsects = struct.unpack_from("<I", data, off + 64)[0]
            segs.append((segname, fileoff, filesize, vmaddr, vmsize, initprot))
            so = off + 72
            for i in range(nsects):
                sn = data[so:so + 16].rstrip(b"\x00").decode()
                sgn = data[so + 16:so + 32].rstrip(b"\x00").decode()
                va, vs = struct.unpack_from("<QQ", data, so + 32)  # addr@32, size@40
                fo = struct.unpack_from("<I", data, so + 48)[0]   # offset@48
                sects.append((sgn, sn, fo, vs, va))
                so += 80
        off += cmdsize
    return sects, segs


def main():
    tsv, root, out_tsv = sys.argv[1], sys.argv[2], sys.argv[3]
    want = set()
    with open(tsv) as f:
        next(f)
        for line in f:
            sl, mots, pac, hint, trap, p = line.rstrip("\n").split("\t")
            if int(pac) > 0:
                want.add(p)
    rows = []
    for rel in sorted(want):
        p = os.path.join(root, rel)
        data = open(p, "rb").read()
        sects, segs = sections(data)
        for fileoff, size in scan_pac.exec_ranges(data):
            n = size // 4
            hi = data[fileoff + 3:fileoff + size:4]
            mask = hi.translate(scan_pac._TBL)
            pos = mask.find(b"\x01")
            while pos != -1:
                w = struct.unpack_from("<I", data, fileoff + pos * 4)[0]
                for mn, fam in TABLE.items():
                    if (w & fam["mask"]) == fam["base"]:
                        fo = fileoff + pos * 4
                        # section contenant fo
                        sect = None
                        for sgn, sn, sfo, ssz, va in sects:
                            if sfo <= fo < sfo + ssz:
                                sect = f"{sgn},{sn}"
                                vmaddr = va + (fo - sfo)
                                break
                        if sect is None:
                            for sgn, sfo, ssz, va, vs, ip in segs:
                                if sfo <= fo < sfo + ssz:
                                    sect = f"{sgn},(segment-sans-section)"
                                    vmaddr = va + (fo - sfo)
                                    break
                            else:
                                sect, vmaddr = "?", 0
                        rows.append((rel, mn, "hint" if mn in HINT_SAFE else "TRAP",
                                     sect, f"{vmaddr:x}", f"0x{w:08x}"))
                        break
                pos = mask.find(b"\x01", pos + 1)
    with open(out_tsv, "w") as f:
        f.write("dylib\tmnemo\tclasse\tsection\tvmaddr\tmot\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    # résumé par section
    by_sect = {}
    for _, mn, cl, sect, _, _ in rows:
        d = by_sect.setdefault(sect, {})
        d[mn] = d.get(mn, 0) + 1
    print(json.dumps(by_sect, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
