#!/usr/bin/env python3
"""rfetch.py — range-fetch d'une entrée zip d'un IPSW distant, PAR MORCEAUX (reprise OK).

Réutilise mix18/m0/tools/ziphead.py (lecture seule) pour localiser l'entrée
(central directory + local file header → offset exact des données, method STORED
pour les .dmg.aea). Télécharge en morceaux de --chunk Mo, append au fichier de
sortie : redémarrable (reprend à la taille déjà présente sur disque).

Usage:
    rfetch.py <url_ipsw> <member> <out> [--chunk-mb 64]
Printe un rapport JSON (offsets, taille, sha256 si --sha).
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "m0", "tools"))
import ziphead  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("member")
    ap.add_argument("out")
    ap.add_argument("--chunk-mb", type=int, default=64)
    a = ap.parse_args()

    total, entries, _ = ziphead.get_cdir(a.url)
    hit = [e for e in entries if e["name"] == a.member]
    if not hit:
        raise SystemExit(f"entrée {a.member} introuvable")
    e = hit[0]
    if e["method"] != 0:
        raise SystemExit(f"entrée non-STORED (method={e['method']}) — ce fetcheur ne la gère pas")
    data_off = ziphead.lfh_data_off(a.url, e["lho"])
    end = e["csize"]  # RELATIF à l'entrée (data_off ajouté dans les ranges)

    have = os.path.getsize(a.out) if os.path.exists(a.out) else 0
    report = dict(url=a.url, member=a.member, ipsw_total=total, csize=e["csize"],
                  usize=e["usize"], data_off=data_off, resume_from=have,
                  out=a.out)
    if have > e["csize"]:
        raise SystemExit(f"out fait {have} > csize {e['csize']} — fichier invalide, à supprimer")

    chunk = a.chunk_mb * 1024 * 1024
    with open(a.out, "ab", buffering=0) as f:
        pos = have
        n_req = 0
        while pos < end:
            hi = min(pos + chunk, end)
            req = urllib.request.Request(
                a.url, headers={"Range": f"bytes={pos + data_off}-{hi + data_off - 1}"})
            with urllib.request.urlopen(req, timeout=300) as r:
                data = r.read()
            if len(data) != hi - pos:
                raise SystemExit(f"short read: {len(data)} != {hi - pos} à {pos}")
            f.write(data)
            pos = hi
            n_req += 1
            print(f"  {pos}/{end} ({100 * pos / end:.1f} %) req#{n_req}", flush=True)
    report["requests"] = n_req
    report["final_size"] = os.path.getsize(a.out)
    report["size_match"] = report["final_size"] == e["csize"]
    h = hashlib.sha256()
    with open(a.out, "rb") as f:
        for blk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(blk)
    report["sha256"] = h.hexdigest()
    print(json.dumps(report, indent=1))
    if not report["size_match"]:
        raise SystemExit("taille finale != csize")
    return 0


if __name__ == "__main__":
    sys.exit(main())
