#!/usr/bin/env python3
"""fetch_member.py — tire une entrée complète d'un IPSW distant (gros dmg.aea autorisés,
contrainte disque documentée : suppression après usage). Réutilise ziphead.py.
Usage: fetch_member.py <url> <member> <out> [--max-bytes N]
"""
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import ziphead as z


def main():
    url, member, out = sys.argv[1], sys.argv[2], sys.argv[3]
    maxb = 1 << 30
    if "--max-bytes" in sys.argv:
        maxb = int(sys.argv[sys.argv.index("--max-bytes") + 1])
    total, entries, fetched = z.get_cdir(url)
    hit = [e for e in entries if e["name"] == member][0]
    if hit["csize"] > maxb:
        raise SystemExit(f"refus: {hit['csize']} > {maxb}")
    off = z.lfh_data_off(url, hit["lho"])
    data = z.fetch(url, off, off + hit["csize"])
    assert len(data) == hit["csize"]
    open(out, "wb").write(data)
    import hashlib
    print(f"downloaded {member}: {len(data)} bytes, sha256={hashlib.sha256(data).hexdigest()[:16]}, saved {out}")


if __name__ == "__main__":
    main()
