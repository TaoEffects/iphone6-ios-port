#!/usr/bin/env python3
"""parse_aea_prologue.py — parse le prologue AEA d'un fichier .dmg.aea (12 octets + auth data)
et dump TOUS les champs AEAAuthData (format: [u32 field_size][key\\0value\\0]...).

Re-dérivation locale du mécanisme documenté par dhinakg/aeota (get_key.py) et
theapplewiki.com/wiki/Apple_Encrypted_Archive. Aucune clé ne doit être inventée :
tout ce qui est affiché vient du fichier.
"""
import base64
import hashlib
import json
import struct
import sys

PROFILES = {
    0: "hkdf_sha256_hmac__none__ecdsa_p256 (signed, non chiffré)",
    1: "hkdf_sha256_aesctr_hmac__symmetric__none (clé symétrique)",
    2: "hkdf_sha256_aesctr_hmac__symmetric__ecdsa_p256 (sym+signé)",
    3: "hkdf_sha256_aesctr_hmac__ecdhe_p256__none (ECDHE)",
    4: "hkdf_sha256_aesctr_hmac__ecdhe_p256__ecdsa_p256 (ECDHE signé)",
    5: "hkdf_sha256_aesctr_hmac__scrypt__none (password)",
}


def main(path):
    data = open(path, "rb").read()
    out = {"file": path, "sha256_head": hashlib.sha256(data).hexdigest()}
    magic = data[:4]
    out["magic"] = magic.decode("latin1")
    if magic != b"AEA1":
        print(json.dumps({"ERROR": "bad magic", "magic": magic.hex()}, indent=1))
        return 1
    profile = int.from_bytes(data[4:7], "little")
    out["profile_id"] = profile
    out["profile"] = PROFILES.get(profile, "inconnu")
    auth_len = struct.unpack_from("<I", data, 8)[0]
    out["auth_data_len"] = auth_len
    blob = data[12:12 + auth_len]
    out["prologue_covered"] = 12 + auth_len
    fields = {}
    p = 0
    order = []
    while p + 4 <= len(blob):
        fsize = struct.unpack_from("<I", blob, p)[0]
        if fsize < 4 or p + fsize > len(blob):
            break
        chunk = blob[p + 4:p + fsize]
        if b"\x00" in chunk:
            k, v = chunk.split(b"\x00", 1)
        else:
            k, v = chunk, b""
        fields[k.decode("utf-8", "replace")] = v
        order.append(k.decode("utf-8", "replace"))
        p += fsize
    out["fields_order"] = order
    fv = {}
    for k, v in fields.items():
        try:
            s = v.decode()
            # essayer json
            try:
                fv[k] = json.loads(s)
                fv[k + "__is_json"] = True
            except Exception:
                fv[k] = s
        except UnicodeDecodeError:
            fv[k] = f"<binaire {len(v)} octets: {v[:48].hex()}...>"
    out["fields"] = fv
    print(json.dumps(out, indent=1, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
