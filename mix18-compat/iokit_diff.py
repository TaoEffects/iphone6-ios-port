#!/usr/bin/env python3
"""mix18-compat — carte des classes IOKit + user clients j42d 22M84 vs ipad7c 22H390.
Axe 3 : quelles classes/personalities le kernel cible expose vs le kernel natif
de l'userspace donor. + strings UserClient (ce que le userspace peut ouvrir).
"""
import json, re, sys

KJ = "/Users/tao/Documents/iphone6-chantier/mix18/kernels/kernel.22M84.j42d.raw"
KI = "/Users/tao/Documents/iphone6-chantier/mix18/kernels/kernel.22H390.ipad7c.raw"
K16 = "/Users/tao/Documents/iphone6-chantier/repos/refract/ipsw/cache/derived/ios16-20M73/j42d/kernel.raw"
sys.path.insert(0, "/Users/tao/Documents/iphone6-chantier/mix18/tools")
from prelink_info import parse

def load(path):
    with open(path, "rb") as f:
        data = f.read()
    return data, parse(data)

def classes_of(kexts):
    """Ensemble des classes déclarées (IOClass des personalities) par bundle."""
    out = {}
    for bid, info in kexts.items():
        for p in info["personalities"]:
            if p["class"]:
                out.setdefault(p["class"], set()).add(bid)
    return out

def uc_strings(data):
    """Strings contenant 'UserClient' (classes que le userspace instancie via
    IOServiceOpen — présentes dans le kernel si le kernel les expose)."""
    return sorted(set(m.group().decode() for m in re.finditer(rb"[\x20-\x7e]{4,80}", data)
                     if b"UserClient" in m.group()))

def main():
    dataJ, kexJ = load(KJ)
    dataI, kexI = load(KI)
    data16, kex16 = load(K16)
    clsJ, clsI, cls16 = classes_of(kexJ), classes_of(kexI), classes_of(kex16)
    print(f"classes personalities : j42d={len(clsJ)} ipad7c={len(clsI)} 16.6={len(cls16)}")
    # classes ipad7c absentes de j42d
    miss = sorted(set(clsI) - set(clsJ))
    print(f"\n=== classes ipad7c SANS j42d 22M84 ({len(miss)}) ===")
    for c in miss:
        print(f"  {c}  <- {sorted(clsI[c])}")
    gain = sorted(set(clsJ) - set(clsI))
    print(f"\n=== classes j42d SANS ipad7c ({len(gain)}) ===")
    for c in gain:
        print(f"  {c}  <- {sorted(clsJ[c])}")
    # UserClient strings
    ucJ, ucI, uc16 = set(uc_strings(dataJ)), set(uc_strings(dataI)), set(uc_strings(data16))
    print(f"\n=== strings 'UserClient' : j42d={len(ucJ)} ipad7c={len(ucI)} 16.6={len(uc16)} ===")
    print("\n--- UserClient ipad7c absentes de j42d (donc inconnues du kernel cible) ---")
    for c in sorted(ucI - ucJ):
        print("  -", c)
    print("\n--- UserClient j42d absentes d'ipad7c ---")
    for c in sorted(ucJ - ucI):
        print("  +", c)
    print("\n--- UserClient 16.6 absentes de 22M84 (régression 16→18 côté kernel tvOS) ---")
    for c in sorted(uc16 - ucJ):
        print("  ?", c)
    # save
    out = {"classes_ipad7c_only": {c: sorted(clsI[c]) for c in miss},
           "classes_j42d_only": {c: sorted(clsJ[c]) for c in gain},
           "uc_ipad7c_only": sorted(ucI - ucJ), "uc_j42d_only": sorted(ucJ - ucI),
           "uc_16_only_vs_22M84": sorted(uc16 - ucJ),
           "clsJ": {c: sorted(v) for c, v in clsJ.items()},
           "clsI": {c: sorted(v) for c, v in clsI.items()}}
    with open("/Users/tao/Documents/iphone6-chantier/mix18/compat/work/iokit_map.json", "w") as f:
        json.dump(out, f, indent=1)
    print("\nOK — work/iokit_map.json")

if __name__ == "__main__":
    main()
