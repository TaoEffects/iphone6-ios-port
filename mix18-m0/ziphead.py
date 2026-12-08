#!/usr/bin/env python3
"""ziphead.py — mix18/m0 : opérations range-request sur un IPSW distant (CDN Apple).

Basé sur mix18/tools/zipfetch.py (M1). Deux modes :
  list            : liste les entrées du central directory (nom, method, csize, usize, offsets)
  extract <member> <out> [--deflate-out f] : extrait une entrée ENTIÈRE (petites entrées :
                    BuildManifest, etc. — ne jamais l'utiliser sur un dmg.aea)
  head <member> <out> <nbytes> : tire uniquement les n premiers octets DÉFLATÉS de l'entrée
                    (pour un prologue AEA : le prologue est en clair dans le flux
                    décompressé — le contenu du zip est STORED pour les gros dmg.aea,
                    sinon on inflate localement).

Printe un rapport JSON sur stdout. Aucun téléchargement complet d'IPSW.
"""
import argparse
import hashlib
import json
import struct
import sys
import urllib.request
import zlib

EOCD_SIG = b"PK\x05\x06"
CDIR_SIG = b"PK\x01\x02"
LFH_SIG = b"PK\x03\x04"
TAIL = 4 * 1024 * 1024


def fetch(url, lo, hi):
    req = urllib.request.Request(url, headers={"Range": f"bytes={lo}-{hi - 1}"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read()
    if len(data) != hi - lo:
        raise ValueError(f"short read: {len(data)} != {hi - lo}")
    return data


def head_size(url):
    req = urllib.request.Request(url, method="HEAD")
    with urllib.request.urlopen(req, timeout=60) as r:
        return int(r.headers["Content-Length"])


def eocd(tail):
    at = tail.rfind(EOCD_SIG)
    if at < 0:
        raise ValueError("EOCD not found")
    n_disk, n_start, n_disk_total, n_total, csize, coff, clen = struct.unpack_from("<HHHHIIH", tail, at + 4)
    if coff == 0xFFFFFFFF or csize == 0xFFFFFFFF or n_total == 0xFFFF:
        z64 = tail.rfind(b"PK\x06\x07")
        if z64 < 0:
            raise ValueError("ZIP64 markers without locator")
        z64_off = struct.unpack_from("<Q", tail, z64 + 8)[0]
        z64 = tail.rfind(b"PK\x06\x06")
        if z64 < 0:
            raise ValueError("ZIP64 EOCD not in tail — increase TAIL")
        (sz,) = struct.unpack_from("<Q", tail, z64 + 4)
        n_total, = struct.unpack_from("<Q", tail, z64 + 32)
        csize, coff = struct.unpack_from("<QQ", tail, z64 + 40)
    return csize, coff, n_total


def cdir_entries(cdir):
    out, p = [], 0
    while p + 46 <= len(cdir) and cdir[p:p + 4] == CDIR_SIG:
        method = struct.unpack_from("<H", cdir, p + 10)[0]
        csize, usize = struct.unpack_from("<II", cdir, p + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cdir, p + 28)
        lho, = struct.unpack_from("<I", cdir, p + 42)
        name = cdir[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        e = p + 46 + nlen
        while e + 4 <= p + 46 + nlen + elen:
            hid, hsz = struct.unpack_from("<HH", cdir, e)
            if hid == 0x0001:
                q = e + 4
                if usize == 0xFFFFFFFF:
                    usize, = struct.unpack_from("<Q", cdir, q); q += 8
                if csize == 0xFFFFFFFF:
                    csize, = struct.unpack_from("<Q", cdir, q); q += 8
                if lho == 0xFFFFFFFF:
                    lho, = struct.unpack_from("<Q", cdir, q); q += 8
            e += 4 + hsz
        out.append(dict(name=name, method=method, csize=csize, usize=usize, lho=lho))
        p += 46 + nlen + elen + clen
    if not out:
        raise ValueError("no central directory entries parsed")
    return out


def get_cdir(url):
    total = head_size(url)
    tail = fetch(url, max(0, total - TAIL), total)
    csize, coff, n = eocd(tail)
    start = total - len(tail)
    if coff < start:
        cdir = fetch(url, coff, coff + csize)
        fetched_extra = csize
    else:
        cdir = tail[coff - start: coff - start + csize]
        fetched_extra = 0
    entries = cdir_entries(cdir)
    return total, entries, TAIL + fetched_extra


def lfh_data_off(url, lho):
    lfh = fetch(url, lho, lho + 512)
    if lfh[:4] != LFH_SIG:
        raise ValueError("local file header signature")
    ln, le = struct.unpack_from("<HH", lfh, 26)
    return lho + 30 + ln + le


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("mode", choices=["list", "extract", "head"])
    ap.add_argument("member", nargs="?")
    ap.add_argument("out", nargs="?")
    ap.add_argument("nbytes", type=int, nargs="?")
    ap.add_argument("--deflate-out")
    a = ap.parse_args()

    total, entries, fetched = get_cdir(a.url)
    report = dict(url=a.url, ipsw_total=total, n_entries=len(entries), fetched=fetched)

    if a.mode == "list":
        report["entries"] = [{k: e[k] for k in ("name", "method", "csize", "usize", "lho")} for e in entries]
        print(json.dumps(report, indent=1))
        return

    hit = [e for e in entries if e["name"] == a.member]
    if not hit:
        raise SystemExit(f"member not found: {a.member}. entries with dmg/kernelcache: "
                        + str(sorted(e["name"] for e in entries if "dmg" in e["name"] or "kernelcache" in e["name"])))
    e = hit[0]
    data_off = lfh_data_off(a.url, e["lho"])
    report.update(member=e["name"], method=e["method"], csize=e["csize"], usize=e["usize"], data_offset=data_off)

    if a.mode == "head":
        n = a.nbytes
        # tirer assez d'octets compressés pour produire n octets décomprés
        if e["method"] == 0:  # stored
            chunk = fetch(a.url, data_off, data_off + n)
            plain = chunk
            report["fetched"] += n
        else:  # deflate — tirer au plus ~n*1.05+64 (pessimiste) puis inflate
            take = min(e["csize"], n + n // 20 + 64)
            chunk = fetch(a.url, data_off, data_off + take)
            d = zlib.decompressobj(-15)
            plain = d.decompress(chunk, n)
            report["fetched"] += take
        open(a.out, "wb").write(plain[:n])
        report["head_sha256"] = hashlib.sha256(plain[:n]).hexdigest()
        report["head_bytes"] = len(plain[:n])
        print(json.dumps(report, indent=1))
        return

    # extract (petites entrées uniquement — garde-fou)
    if e["csize"] > 50 * 1024 * 1024:
        raise SystemExit("refus: entrée > 50 Mo — utiliser head")
    raw = fetch(a.url, data_off, data_off + e["csize"])
    report["fetched"] += e["csize"]
    open(a.out, "wb").write(raw)
    report["raw_sha256"] = hashlib.sha256(raw).hexdigest()
    if e["method"] == 8:
        plain = zlib.decompressobj(-15).decompress(raw)
        assert len(plain) == e["usize"]
        out = a.deflate_out or a.out + ".plain"
        open(out, "wb").write(plain)
        report["plain_sha256"] = hashlib.sha256(plain).hexdigest()
        report["plain_path"] = out
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
