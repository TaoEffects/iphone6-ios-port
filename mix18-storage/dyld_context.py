#!/usr/bin/env python3
"""Contexte imprimable autour des occurrences d'un needle dans le dyld cache 16."""
import sys
from pathlib import Path

sys.path.insert(0, "/Users/tao/Documents/iphone6-chantier/repos/refract")
from core.dyld_cache import DyldCache  # noqa: E402

CACHE = Path("/Users/tao/Documents/iphone6-chantier/repos/refract/ipsw/cache/derived/ios16-20H392/dyld4k/dyld_shared_cache_arm64")


def runs(data, base_addr):
    out = []
    start = None
    for i, b in enumerate(data):
        ok = 32 <= b < 127 or b in (0x09,)
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            if i - start >= 4:
                out.append((base_addr + start, data[start:i].decode("ascii", "replace")))
            start = None
    if start is not None and len(data) - start >= 4:
        out.append((base_addr + start, data[start:].decode("ascii", "replace")))
    return out


def main():
    needle = sys.argv[1].encode()
    with DyldCache(CACHE) as cache:
        for m in cache.mappings:
            data = cache.read(m.address, m.size)
            off = 0
            while True:
                idx = data.find(needle, off)
                if idx < 0:
                    break
                lo = max(0, idx - 120)
                hi = min(len(data), idx + len(needle) + 160)
                blob = data[lo:hi]
                print(f"--- {Path(m.path).name} off={m.file_offset + idx:#x}")
                for addr, s in runs(blob, m.address + lo):
                    if len(s) >= 6:
                        print(f"    {addr:#x}: {s!r}")
                off = idx + 1


if __name__ == "__main__":
    main()
