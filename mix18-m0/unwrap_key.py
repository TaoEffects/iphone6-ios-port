#!/usr/bin/env python3
"""unwrap_key.py — déballer la clé symétrique d'un .dmg.aea (mix18/m0).

Mécanisme (re-dérivé de dhinakg/aeota get_key.py, vérifié sur nos fichiers) :
  auth data du prologue AEA contient
    com.apple.wkms.fcs-response = {"enc-request": b64, "wrapped-key": b64}
    com.apple.wkms.fcs-key-url  = URL publique du PEM privé EC P-256
  HPKE (DHKEM_P256_HKDF_SHA256, HKDF_SHA256, AES_256_GCM) :
    recipient = suite.create_recipient_context(enc_request, privkey_pem)
    symmetric_key = recipient.open(wrapped_key)

Usage: unwrap_key.py <fichier-prologue-aea> <pem> [--label LABEL]
Sortie: JSON {label, key_b64, key_hex, key_len, key_url}
"""
import argparse
import base64
import json
import struct
import sys

from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey

suite = CipherSuite.new(KEMId.DHKEM_P256_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.AES256_GCM)


def read_fields(path):
    data = open(path, "rb").read()
    assert data[:4] == b"AEA1", "pas un AEA"
    auth_len = struct.unpack_from("<I", data, 8)[0]
    blob = data[12:12 + auth_len]
    fields = {}
    p = 0
    while p + 4 <= len(blob):
        fsize = struct.unpack_from("<I", blob, p)[0]
        if fsize < 4 or p + fsize > len(blob):
            break
        chunk = blob[p + 4:p + fsize]
        k, v = chunk.split(b"\x00", 1)
        fields[k.decode()] = v
        p += fsize
    return fields


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("aea_head")
    ap.add_argument("pem")
    ap.add_argument("--label", default="")
    a = ap.parse_args()

    fields = read_fields(a.aea_head)
    resp = json.loads(fields["com.apple.wkms.fcs-response"].decode())
    enc_request = base64.b64decode(resp["enc-request"])
    wrapped = base64.b64decode(resp["wrapped-key"])
    key_url = fields["com.apple.wkms.fcs-key-url"].decode()

    privkey = KEMKey.from_pem(open(a.pem).read())
    recipient = suite.create_recipient_context(enc_request, privkey)
    pt = recipient.open(wrapped)

    out = {
        "label": a.label or a.aea_head,
        "key_url": key_url,
        "pem": a.pem,
        "key_len_bytes": len(pt),
        "key_b64": "base64:" + base64.b64encode(pt).decode(),
        "key_hex": pt.hex(),
    }
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
