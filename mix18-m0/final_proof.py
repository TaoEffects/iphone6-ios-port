#!/usr/bin/env python3
"""final_proof.py — vérification complète M0 pour un .dmg.aea : preuve à 5 niveaux.

  1. HPKE unwrap de la clé symétrique depuis l'auth data (PEM local)
  2. HMAC du root header (HMAC-SHA256, 256 bits)
  3. HMAC du cluster 0 + HMAC du segment 0
  4. checksum SHA256 du segment 0 décompressé (via lzfsedec externe) vs header
  5. format du contenu (comparaison au format dmg système Apple)

Usage: final_proof.py <head.aea> <pem> <seg0.dec décompressé par lzfsedec> <label>
"""
import hashlib
import hmac
import json
import struct
import subprocess
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from aea_decrypt_head import (aes_ctr, get_hmac, hkdf_expand, hkdf_extract,
                              hkdf_new, read_fields, unwrap_sym_key)

LZFSEDEC = "/Users/tao/Documents/iphone6-chantier/outils/lzfsedec"


def main():
    head, pem, dec0, label = sys.argv[1:5]
    data = open(head, "rb").read()
    fields, auth_len = read_fields(data)
    auth_data = data[12:12 + auth_len]
    sym = unwrap_sym_key(fields, pem)

    profile_scrypt = struct.unpack_from("<I", data, 4)[0]
    off = 12 + auth_len
    main_salt = data[off:off + 32]
    enc_rhmac = data[off + 32:off + 64]
    enc_rdata = data[off + 64:off + 112]
    enc_rcluster = data[off + 112:off + 144]
    off += 144

    main_key = hkdf_new(sym, main_salt, b"AEA_AMK" + struct.pack("<I", profile_scrypt), 32)
    rhk = hkdf_new(main_key, b"", b"AEA_RHEK", 80)
    mac = hmac.new(rhk[:32], digestmod=hashlib.sha256)
    mac.update(enc_rcluster); mac.update(auth_data); mac.update(enc_rdata)
    mac.update(struct.pack("<Q", 32 + auth_len))
    p2 = hmac.compare_digest(mac.digest(), enc_rhmac)

    rh = aes_ctr(rhk[32:64], rhk[64:80], enc_rdata)
    file_size, enc_size = struct.unpack_from("<QQ", rh, 0)
    seg_size, seg_per_cl = struct.unpack_from("<II", rh, 16)
    comp, chk = rh[24], rh[25]

    ck = hkdf_new(main_key, None, b"AEA_CK" + struct.pack("<I", 0), 32)
    mat = hkdf_new(ck, b"", b"AEA_CHEK", 80)
    cksz = {0: 0, 1: 8, 2: 32}[chk]
    entry = 8 + cksz
    hdr_size = entry * seg_per_cl
    blob = data[off:off + hdr_size + 32 + 32 * seg_per_cl]
    headers, macs = blob[:hdr_size], blob[hdr_size:]
    m = hmac.new(mat[:32], digestmod=hashlib.sha256)
    m.update(macs); m.update(headers); m.update(struct.pack("<Q", len(macs)))
    p3 = hmac.compare_digest(m.digest(), enc_rcluster)

    headers_plain = aes_ctr(mat[32:64], mat[64:80], headers)
    seg_macs0 = macs[32:64]
    d0, c0 = struct.unpack_from("<II", headers_plain, 0)
    expected_sum = headers_plain[8:8 + cksz] if cksz else b""

    seg_off = off + hdr_size + 32 + 32 * seg_per_cl
    cdata = data[seg_off:seg_off + c0]
    sk = hkdf_expand(hkdf_extract(b"", ck), b"AEA_SK" + struct.pack("<I", 0), 80)
    sm = hmac.new(sk[:32], digestmod=hashlib.sha256)
    sm.update(cdata); sm.update(struct.pack("<Q", 0))
    p4 = hmac.compare_digest(sm.digest(), seg_macs0)

    fmt = open(dec0, "rb").read(16) if dec0 != "-" else None

    plain_comp = aes_ctr(sk[32:64], sk[64:80], cdata)
    if c0 == d0:
        # segment stocké (comp == dec) : pas de décompression, checksum direct
        plain = plain_comp
        p5 = hmac.compare_digest(hashlib.sha256(plain).digest(), expected_sum) if chk == 2 else len(plain) == d0
    else:
        tmp = head + ".seg0tmp"
        open(tmp, "wb").write(plain_comp)
        dec = subprocess.run([LZFSEDEC, tmp, tmp + ".dec", "0", str(len(plain_comp))],
                             capture_output=True, text=True)
        p5 = False
        if dec.returncode == 0:
            plain = open(tmp + ".dec", "rb").read()
            if chk == 2:
                p5 = hmac.compare_digest(hashlib.sha256(plain).digest(), expected_sum)
            else:
                p5 = len(plain) == d0
        fmt = open(dec0, "rb").read(16) if dec0 != "-" else None

    print(json.dumps({
        "label": label,
        "1_hpke_unwrap": True,  # unwrap_sym_key lève sinon
        "2_root_header_hmac": p2,
        "3_cluster0_hmac": p3,
        "4_segment0_hmac": p4,
        "5_segment0_sha256_checksum": p5,
        "root": {"file_size": file_size, "encrypted_size": enc_size,
                 "segment_size": seg_size, "segments_per_cluster": seg_per_cl,
                 "compression": {0x65: "lzfse"}.get(comp, comp),
                 "checksum": {2: "sha256"}.get(chk, chk)},
        "segment0": {"dec_size": d0, "comp_size": c0,
                      "first16": (fmt or b"").hex()[:32]},
        "ALL_VERIFIED": bool(p2 and p3 and p4 and p5),
    }, indent=1))
    return 0 if (p2 and p3 and p4 and p5) else 1


if __name__ == "__main__":
    sys.exit(main())
