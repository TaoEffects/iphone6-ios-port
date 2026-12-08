#!/usr/bin/env python3
"""Attribution string→image pour le dyld cache 16 (dyld4k extrait).

Usage: scan_dyld.py <needle> [<needle>...]
Pour chaque occurrence du needle dans chaque sous-cache :
  offset fichier → adresse VM (mappings) → image propriétaire (ranges).
Sortie: TSV needle, subcache, offset, adresse, image.
"""
import sys
from bisect import bisect_right
from pathlib import Path

sys.path.insert(0, "/Users/tao/Documents/iphone6-chantier/repos/refract")
from core.dyld_cache import DyldCache  # noqa: E402

CACHE = Path("/Users/tao/Documents/iphone6-chantier/repos/refract/ipsw/cache/derived/ios16-20H392/dyld4k/dyld_shared_cache_arm64")


def main():
    needles = [n.encode() for n in sys.argv[1:]]
    with DyldCache(CACHE) as cache:
        # image ranges triés par adresse
        items = sorted(cache.images.items(), key=lambda kv: kv[1])
        starts = [addr for _, addr in items]
        # table fichier→mappings (offset fichier → adresse)
        by_file = {}
        for m in cache.mappings:
            by_file.setdefault(Path(m.path).name, []).append((m.file_offset, m.size, m.address))
        for name, maps in by_file.items():
            maps.sort()
        print("needle\tsubcache\toff\taddr\timage")
        for needle in needles:
            for m in cache.mappings:
                path = Path(m.path)
                data = cache.read(m.address, m.size)
                off = 0
                while True:
                    idx = data.find(needle, off)
                    if idx < 0:
                        break
                    addr = m.address + idx
                    # image propriétaire
                    i = bisect_right(starts, addr) - 1
                    label = items[i][0] if i >= 0 else "?"
                    print(f"{needle.decode()}\t{path.name}\t{m.file_offset + idx:#x}\t{addr:#x}\t{label}")
                    off = idx + 1


if __name__ == "__main__":
    main()
