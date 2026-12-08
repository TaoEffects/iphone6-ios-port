#!/usr/bin/env python3
"""aea_decrypt_head.py — preuve de décryption AEA profile 1 sur un prologue + début de cluster.

Implémente le format exact documenté par blacktop/ipsw (pkg/aea/decrypt.go, MIT) et
theapplewiki.com/wiki/Apple_Encrypted_Archive, en Python pur (hkdf/hmac/aes via la
librairie `cryptography`). Chaque étape imprime VERIFIED/FAILED :

  1. prologue : magic, profile, auth data
  2. mainKey      = HKDF-SHA256(sym, mainSalt, "AEA_AMK"+u32le(ProfileAndScrypt))
  3. rootHdrKey   = HKDF-SHA256(mainKey, "", "AEA_RHEK")  → MAC32+Key32+IV16
  4. HMAC du root header : HMAC-SHA256(MAC, ClusterHmac||authData||Data||u64le(32+authLen))
  5. root header déchiffré : FileSize, EncryptedSize, SegmentSize, SegmentsPerCluster,
     Compression, Checksum
  6. cluster 0 : ck = HKDF(mainKey, "AEA_CK"+0) ; material = HKDF(ck, "AEA_CHEK")
     HMAC du cluster vérifié contre ClusterHmac du root header
  7. segment 0 : clé = HKDF-Expand(HKDF-Extract(ck), "AEA_SK"+0) ; HMAC du segment
     vérifié, données déchiffrées (+ checksum si alg = SHA256 et données entières)

Usage: aea_decrypt_head.py <head.bin> (--sym-hex H | --pem PEM --aea-head-for-unwrap H) \
        [--known-aea-size N] [--max-display 96]
"""
import argparse
import base64
import hashlib
import hmac
import json
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

AES_BLOCK = 16


def hkdf_new(secret, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def hkdf_expand(prk, info, length):
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def hkdf_extract(salt, ikm):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"")._extract(ikm)


def get_hmac(key, data, salt=None):
    """HMAC_AD de la spec : HMAC(key, salt + data + u64le(len(salt))) — salt optionnel."""
    mac = hmac.new(key, digestmod=hashlib.sha256)
    if salt:
        mac.update(salt)
    mac.update(data)
    mac.update(struct.pack("<Q", len(salt or b"")))
    return mac.digest()


def aes_ctr(key, iv, data):
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return enc.update(data) + enc.finalize()


CHECKSUM_SIZE = {0: 0, 1: 8, 2: 32}   # none, murmur, sha256
COMPRESSION = {0x2D: "none", 0x34: "lz4", 0x62: "lzbitmap", 0x65: "lzfse",
               0x66: "lzvn", 0x78: "lzma", 0x7A: "zlib"}


def unwrap_sym_key(fields, pem_path):
    from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey
    suite = CipherSuite.new(KEMId.DHKEM_P256_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)
    resp = json.loads(fields["com.apple.wkms.fcs-response"].decode())
    enc_request = base64.b64decode(resp["enc-request"])
    wrapped = base64.b64decode(resp["wrapped-key"])
    privkey = KEMKey.from_pem(open(pem_path).read())
    return suite.create_recipient_context(enc_request, privkey).open(wrapped)


def read_fields(data):
    assert data[:4] == b"AEA1"
    auth_len = struct.unpack_from("<I", data, 8)[0]
    blob = data[12:12 + auth_len]
    fields, p = {}, 0
    while p + 4 <= len(blob):
        fsize = struct.unpack_from("<I", blob, p)[0]
        if fsize < 4 or p + fsize > len(blob):
            break
        k, v = blob[p + 4:p + fsize].split(b"\x00", 1)
        fields[k.decode()] = v
        p += fsize
    return fields, auth_len


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("head")
    ap.add_argument("--sym-hex")
    ap.add_argument("--sym-b64")
    ap.add_argument("--pem")
    ap.add_argument("--known-aea-size", type=int)
    ap.add_argument("--max-display", type=int, default=96)
    ap.add_argument("--dump-segment0", help="écrire le segment 0 déchiffré (données compressées) dans ce fichier")
    a = ap.parse_args()

    data = open(a.head, "rb").read()
    report = {"head": a.head, "head_len": len(data)}
    ok = True

    magic = data[:4]
    profile_scrypt = struct.unpack_from("<I", data, 4)[0]
    auth_len = struct.unpack_from("<I", data, 8)[0]
    profile = profile_scrypt & 0xFFFFFF
    report["magic"] = magic.decode("latin1")
    report["profile"] = profile
    report["scrypt_strength"] = profile_scrypt >> 24
    assert magic == b"AEA1" and profile == 1, "pas un AEA profile 1"

    auth_data = data[12:12 + auth_len]
    fields, _ = read_fields(data)
    report["auth_fields"] = sorted(fields.keys())

    if a.sym_hex:
        sym = bytes.fromhex(a.sym_hex)
    elif a.sym_b64:
        sym = base64.b64decode(a.sym_b64)
    else:
        assert a.pem, "--sym-hex/--sym-b64 ou --pem requis"
        sym = unwrap_sym_key(fields, a.pem)
    report["sym_key_len"] = len(sym)

    off = 12 + auth_len
    main_salt = data[off:off + 32]
    off += 32
    enc_rhmac = data[off:off + 32]
    enc_rdata = data[off + 32:off + 80]
    enc_rcluster = data[off + 80:off + 112]
    off += 112
    report["prologue_end_offset"] = off

    # ---- main key + root header key
    main_key = hkdf_new(sym, main_salt, b"AEA_AMK" + struct.pack("<I", profile_scrypt), 32)
    rhk_raw = hkdf_new(main_key, b"", b"AEA_RHEK", 80)
    rh_mac, rh_key, rh_iv = rhk_raw[:32], rhk_raw[32:64], rhk_raw[64:80]

    # ---- preuve 1 : HMAC du root header
    mac = hmac.new(rh_mac, digestmod=hashlib.sha256)
    mac.update(enc_rcluster)
    mac.update(auth_data)
    mac.update(enc_rdata)
    mac.update(struct.pack("<Q", 32 + auth_len))
    computed = mac.digest()
    root_hmac_ok = hmac.compare_digest(computed, enc_rhmac)
    report["root_header_hmac_expected"] = enc_rhmac.hex()
    report["root_header_hmac_computed"] = computed.hex()
    report["root_header_hmac_VERIFIED"] = root_hmac_ok
    ok &= root_hmac_ok

    # ---- root header déchiffré
    rh = aes_ctr(rh_key, rh_iv, enc_rdata)
    file_size, enc_size = struct.unpack_from("<QQ", rh, 0)
    seg_size, seg_per_cl = struct.unpack_from("<II", rh, 16)
    comp, chk = rh[24], rh[25]
    root = dict(file_size=file_size, encrypted_size=enc_size, segment_size=seg_size,
                segments_per_cluster=seg_per_cl, compression=COMPRESSION.get(comp, hex(comp)),
                checksum={0: "none", 1: "murmur", 2: "sha256"}.get(chk, chk))
    report["root_header"] = root
    if a.known_aea_size:
        report["encrypted_size_matches_zip_entry"] = (enc_size == a.known_aea_size)
        ok &= (enc_size == a.known_aea_size)

    # ---- cluster 0 : clé + matériel
    ck = hkdf_new(main_key, None, b"AEA_CK" + struct.pack("<I", 0), 32)
    mat = hkdf_new(ck, b"", b"AEA_CHEK", 80)
    c_mac, c_key, c_iv = mat[:32], mat[32:64], mat[64:80]

    cksz = CHECKSUM_SIZE[chk]
    entry = 8 + cksz
    hdr_size = entry * seg_per_cl
    cluster_blob = data[off:off + hdr_size + 32 + 32 * seg_per_cl]
    if len(cluster_blob) < hdr_size + 32 + 32 * seg_per_cl:
        report["cluster0"] = "TRONQUÉ dans le head — preuve root header suffisante"
        print(json.dumps(report, indent=1))
        return 0 if ok else 1
    headers = cluster_blob[:hdr_size]
    macs = cluster_blob[hdr_size:]
    mac0 = hmac.new(c_mac, digestmod=hashlib.sha256)
    mac0.update(macs)          # salt = next cluster hmac + segment hmacs
    mac0.update(headers)
    mac0.update(struct.pack("<Q", len(macs)))
    computed_c = mac0.digest()
    cluster_hmac_ok = hmac.compare_digest(computed_c, enc_rcluster)
    report["cluster0_hmac_expected"] = enc_rcluster.hex()
    report["cluster0_hmac_computed"] = computed_c.hex()
    report["cluster0_hmac_VERIFIED"] = cluster_hmac_ok
    ok &= cluster_hmac_ok

    headers_plain = aes_ctr(c_key, c_iv, headers)
    next_cluster_hmac = macs[:32]
    seg_macs = [macs[32 + 32 * i:32 + 32 * (i + 1)] for i in range(seg_per_cl)]

    # ---- segments du cluster 0 : liste des premiers
    segs = []
    out_off = 0
    for i in range(seg_per_cl):
        e = headers_plain[i * entry:(i + 1) * entry]
        d_size, c_size = struct.unpack_from("<II", e, 0)
        segs.append(dict(index=i, dec_size=d_size, comp_size=c_size))
        out_off += d_size
        if len(segs) >= 8:
            break
    report["cluster0_first_segments"] = segs

    # ---- preuve 3 : segment 0 — HMAC + déchiffrement
    s0 = segs[0]
    prk = hkdf_extract(b"", ck)
    sk = hkdf_expand(prk, b"AEA_SK" + struct.pack("<I", 0), 80)
    s_mac, s_key, s_iv = sk[:32], sk[32:64], sk[64:80]
    seg_data_off = off + hdr_size + 32 + 32 * seg_per_cl
    avail = len(data) - seg_data_off
    have_full = avail >= s0["comp_size"]
    report["segment0"] = dict(dec_size=s0["dec_size"], comp_size=s0["comp_size"],
                              available_bytes=avail, have_full=have_full)
    if have_full:
        cdata = data[seg_data_off:seg_data_off + s0["comp_size"]]
        smac = hmac.new(s_mac, digestmod=hashlib.sha256)
        smac.update(cdata)
        smac.update(struct.pack("<Q", 0))
        s_ok = hmac.compare_digest(smac.digest(), seg_macs[0])
        report["segment0_hmac_VERIFIED"] = s_ok
        ok &= s_ok
        plain = aes_ctr(s_key, s_iv, cdata)
        if a.dump_segment0:
            open(a.dump_segment0, "wb").write(plain)
            report["segment0_dumped_to"] = a.dump_segment0
        if chk == 2 and s0["dec_size"] == s0["comp_size"]:
            sha = hashlib.sha256(plain).digest()
            e = headers_plain[0:entry]
            s_ok2 = hmac.compare_digest(sha, e[8:40])
            report["segment0_sha256_checksum_VERIFIED"] = s_ok2
            ok &= s_ok2
        if s0["dec_size"] == s0["comp_size"]:
            report["segment0_plain_first_bytes_hex"] = plain[:a.max_display].hex()
            report["segment0_plain_ascii"] = "".join(
                chr(b) if 32 <= b < 127 else "." for b in plain[:a.max_display])
            gpt = plain[512:520]
            report["segment0_gpt_at_512"] = gpt.decode("latin1")
            report["segment0_looks_like_dmg_gpt"] = (gpt == b"EFI PART")
    print(json.dumps(report, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
