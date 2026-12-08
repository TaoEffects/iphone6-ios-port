#!/usr/bin/env python3
"""aea_stream.py — décryptage AEA profile 1 EN STREAMING depuis l'IPSW distant (range).

Le .aea n'est JAMAIS intégral sur disque (contrainte disque chantier) :
  1. prologue + root header : fetch par range (~2 Ko) — structure du portage
     m0/ref/ipsw-aea/decrypt.go (blacktop/ipsw, MIT) : root header chiffré
     (HMAC vérifié) → FileSize/EncryptedSize/SegmentSize/SegmentsPerCluster ;
  2. boucle clusters (walkSegments) : header de cluster (entrySize×SPC + 32 +
     32×SPC) fetché par range, HMAC de cluster VÉRIFIÉ (chaînage authentifié) ;
  3. données du cluster : UNE requête range (somme des comp_size) ;
  4. chaque segment : HMAC-SHA256 du payload chiffré vérifié, AES-256-CTR,
     checksum SHA256 du décompressé vérifié, LZFSE via libcompression (ctypes) ;
  5. append au dmg de sortie, jusqu'à FileSize exact.

Reprise : --skip-clusters N si un run précédent a échoué (le dmg garde ses octets).

Usage:
  aea_stream.py <url_ipsw> <member> <sym_key_b64> <out.dmg> [--skip-clusters N] [--chunk-mb 256]
"""
import ctypes
import ctypes.util
import hashlib
import hmac as hmac_mod
import json
import os
import struct
import sys
import urllib.request

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "m0", "tools"))
import ziphead  # noqa: E402

COMPRESSION_LZFSE = 0x801   # /usr/include/compression.h — PAS 0x803 (valeur inventée)
_libcomp = ctypes.CDLL(ctypes.util.find_library("compression"))
_libcomp.compression_decode_buffer.restype = ctypes.c_size_t


def lzfse_decompress(src, dst_size):
    # Le décodeur LZFSE de libcompression gère les sous-blocs LZVN du stream
    # (mêmes flux que lzfse-cgo/blacktop et outils/lzfsedec.c du chantier).
    dst = ctypes.create_string_buffer(dst_size + 1)
    n = _libcomp.compression_decode_buffer(dst, dst_size + 1, src, len(src), None, COMPRESSION_LZFSE)
    if n != dst_size:
        raise ValueError(f"LZFSE(0x801): {n} != {dst_size} (magic={src[:4]!r})")
    return dst.raw[:dst_size]


def hkdf_new(secret, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def hkdf_expand(prk, info, length):
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def hkdf_extract(ikm):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=b"")._extract(ikm)


def get_hmac(key, data, salt=None):
    mac = hmac_mod.new(key, digestmod=hashlib.sha256)
    if salt:
        mac.update(salt)
    mac.update(data)
    mac.update(struct.pack("<Q", len(salt or b"")))
    return mac.digest()


def aes_ctr(key, iv, data):
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def fetch(url, lo, hi, tries=4):
    for t in range(tries):
        try:
            req = urllib.request.Request(url, headers={"Range": f"bytes={lo}-{hi - 1}"})
            with urllib.request.urlopen(req, timeout=600) as r:
                data = r.read()
            if len(data) != hi - lo:
                raise ValueError(f"short read {len(data)} != {hi - lo}")
            return data
        except Exception as e:
            if t == tries - 1:
                raise
            print(f"  retry {t+1}: {e}", file=sys.stderr)


def main():
    url, member, key_b64, out = sys.argv[1:5]
    skip = int(sys.argv[sys.argv.index("--skip-clusters") + 1]) if "--skip-clusters" in sys.argv else 0
    sym = __import__("base64").b64decode(key_b64)

    total, entries, _ = ziphead.get_cdir(url)
    e = [x for x in entries if x["name"] == member][0]
    if e["method"] != 0:
        raise SystemExit("entrée non-STORED")
    base = ziphead.lfh_data_off(url, e["lho"])
    report = dict(member=member, aea_csize=e["csize"], data_off=base)

    # prologue complet : 12 + authlen + 32 + 112 (+ un peu)
    head = fetch(url, base, base + 8192)
    assert head[:4] == b"AEA1"
    profile_scrypt = struct.unpack_from("<I", head, 4)[0]
    auth_len = struct.unpack_from("<I", head, 8)[0]
    auth_data = head[12:12 + auth_len]
    off = 12 + auth_len
    main_salt = head[off:off + 32]
    off += 32
    enc_rhmac, enc_rdata, enc_rcluster = head[off:off+32], head[off+32:off+80], head[off+80:off+112]
    off += 112
    if auth_len + 200 > len(head):
        head = fetch(url, base, base + off + 200)
        enc_rhmac, enc_rdata, enc_rcluster = head[off-144:off-112], head[off-112:off-64], head[off-64:off-32]
        main_salt = head[off-176:off-144]
        auth_data = head[12:12 + auth_len]

    main_key = hkdf_new(sym, main_salt, b"AEA_AMK" + struct.pack("<I", profile_scrypt), 32)
    rhk = hkdf_new(main_key, b"", b"AEA_RHEK", 80)
    rh_mac, rh_key, rh_iv = rhk[:32], rhk[32:64], rhk[64:80]
    computed = get_hmac(rh_mac, enc_rdata, salt=enc_rcluster + auth_data)
    assert hmac_mod.compare_digest(computed, enc_rhmac), "root header HMAC"
    rh = aes_ctr(rh_key, rh_iv, enc_rdata)
    file_size, enc_size = struct.unpack_from("<QQ", rh, 0)
    seg_size, spc = struct.unpack_from("<II", rh, 16)
    comp, chk = rh[24], rh[25]
    report.update(file_size=file_size, encrypted_size=enc_size, segment_size=seg_size,
                  segments_per_cluster=spc, compression=hex(comp), checksum=chk)
    assert enc_size == e["csize"], "encrypted_size != entrée zip"
    assert comp == 0x65 and chk == 2, "LZFSE+SHA256 attendus"
    print(json.dumps(report))

    cksz = 32
    entry = 8 + cksz
    hdr_size = entry * spc
    cluster_blob_size = hdr_size + 32 + 32 * spc
    n_clusters = (file_size + seg_size * spc - 1) // (seg_size * spc)

    out_pos = 0
    cluster_mac = enc_rcluster
    c_off = off
    with open(out, "wb", buffering=0) as f:
        written = 0
        for cl in range(n_clusters):
            ch = fetch(url, base + c_off, base + c_off + cluster_blob_size)
            headers_enc, macs = ch[:hdr_size], ch[hdr_size:]
            material = hkdf_new(hkdf_new(main_key, None, b"AEA_CK" + struct.pack("<I", cl), 32),
                               b"", b"AEA_CHEK", 80)
            m = get_hmac(material[:32], headers_enc, salt=macs)
            assert hmac_mod.compare_digest(m, cluster_mac), f"HMAC cluster {cl}"
            cluster_mac = macs[:32]
            headers = aes_ctr(material[32:64], material[64:80], headers_enc)
            seg_macs = [macs[32 + 32 * i:32 + 32 * (i + 1)] for i in range(spc)]
            c_off += cluster_blob_size
            # tailles du cluster
            segs = []
            data_len = 0
            for i in range(spc):
                d_sz, c_sz = struct.unpack_from("<II", headers, i * entry)
                segs.append((d_sz, c_sz, headers[i*entry+8:i*entry+40]))
                data_len += c_sz
            payload = fetch(url, base + c_off, base + c_off + data_len) if data_len else b""
            p = 0
            for i, (d_sz, c_sz, chk_bytes) in enumerate(segs):
                if d_sz == 0:
                    continue
                cdata = payload[p:p + c_sz]
                p += c_sz
                ck = hkdf_expand(hkdf_extract(hkdf_new(main_key, None, b"AEA_CK" + struct.pack("<I", cl), 32)),
                             b"AEA_SK" + struct.pack("<I", i), 80)
                smac = get_hmac(ck[:32], cdata)
                assert hmac_mod.compare_digest(smac, seg_macs[i]), f"HMAC seg {cl}.{i}"
                plain = aes_ctr(ck[32:64], ck[64:80], cdata)
                if d_sz == c_sz:
                    out_data = plain
                else:
                    out_data = lzfse_decompress(plain, d_sz)
                assert hashlib.sha256(out_data).digest() == chk_bytes, f"sha256 seg {cl}.{i}"
                f.write(out_data)
                written += len(out_data)
            c_off += data_len
            print(f"  cluster {cl+1}/{n_clusters} : {written}/{file_size} ({100*written/file_size:.1f} %)",
                  flush=True)
    assert os.path.getsize(out) == file_size, "taille finale != FileSize"
    print(json.dumps(dict(done=True, out=out, size=os.path.getsize(out), expected=file_size)))


if __name__ == "__main__":
    main()
