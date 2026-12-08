#!/usr/bin/env python3
"""strip_tv_18 — tri des kexts du kernel tvOS 18.6 22M84 pour DT n61 (iPhone 6).

M1 : liste garder/supprimer + justifications + préconditions du peeling
(méthode strip_tv.py 16.6, cible N56 ; le DT n61 partage la même absence de
nœuds tvOS : pas de displayport/lpdp-phy, pas de stdp2700/pHDMIe, pas de mcu,
pas de lan0/lan1 HSIC, pas de pmon,1).

Candidats (validés sur le kernel 18.6, cf. sortie) :
  REMOVE   — kexts tvOS-only, aucune personality ne peut matcher le DT n61 ;
  OPTIONAL — plugin de service tvOS sans dépendant.

Chaque candidat est vérifié byte-exact dans _PrelinkInfoDictionary :
  1. présent ;
  2. AUCUN kext conservé ne le référence dans OSBundleLibraries (règle select()
     du strip_tv.py 16 : sinon la résolution de symboles casserait) ;
  3. personalities listées (provider + IONameMatch) pour revue DT.

Sortie : kext-table-22M84.json (garder/supprimer par kext + raison) et la
liste des kexts NOUVEAUX en 18.6 par rapport au kernel 16.6 (20M73, mêmes
candidats) — à trier en M2 s'ils matchent du matériel tvOS-only.

    python3 strip_tv_18.py <kernel.22M84.j42d.raw> [--kernel16 <20M73.raw>] [--out dir]
"""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
from prelink_info import parse  # noqa: E402

REMOVE = {
    "com.apple.driver.AppleANXDPTX": "transmetteur HDMI/DP tvOS — personalities displayport/lpdp-phy,* ; n61 DT sans ce nœud",
    "com.apple.iokit.IODisplayPortFamily": "dépendu seulement par ANXDPTX/STDP2700 (nub IODPDevice créé uniquement par eux)",
    "com.apple.driver.AppleSTDP2700": "pont HDMI tvOS (pHDMIe / stdp2700-gpio) ; n61 DT sans",
    "com.apple.driver.AppleTVIR": "IR Apple TV — IONameMatch=mcu ; n61 DT sans mcu",
    "com.apple.driver.AppleBluetoothRemote": "HID BT Siri Remote (VID 76 + PID fixe) ; rien sur n61",
    "com.apple.driver.AppleHSICEthernet": "LAN HSIC Apple TV (lan0/lan1) ; n61 DT sans",
    "com.apple.driver.AppleExternalPowerMonitor": "pmon,1 via OnboardSerial ; n61 DT sans",
    "com.apple.driver.TiSerialFlasherIOCtrl": "flash MCU Apple TV (mcu/mcu-nmi) ; n61 DT sans",
}
OPTIONAL = {
    "com.apple.plugin.IOgPTPPlugin": "plugin Wi-Fi TSN/gPTP tvOS (IO80211Controller/IOTimeSyncClockManager), aucun dépendant",
}

K = 0xFFFFFFF000000000


def load_prelink(path):
    d = open(path, "rb").read()
    secs = []
    n = struct.unpack_from("<I", d, 16)[0]
    p = 32
    for _ in range(n):
        cmd, length = struct.unpack_from("<II", d, p)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", d, p + 64)[0]
            q = p + 72
            for _ in range(nsects):
                sect = d[q:q+16].rstrip(b"\0").decode()
                if sect == "__info":
                    svm, ssize = struct.unpack_from("<QQ", d, q + 32)
                    sfo = struct.unpack_from("<I", d, q + 48)[0]
                    return parse(d[sfo:sfo + ssize])
        p += length
    raise ValueError("pas de __PRELINK_INFO __info")


def main():
    args = sys.argv[1:]
    kpath = args[0]
    outdir, k16 = ".", None
    if "--out" in args:
        outdir = args[args.index("--out") + 1]
    if "--kernel16" in args:
        k16 = args[args.index("--kernel16") + 1]

    kexts = load_prelink(kpath)
    print(f"{len(kexts)} kexts dans _PrelinkInfoDictionary (22M84)")
    chosen = dict(REMOVE)
    chosen.update(OPTIONAL)

    missing = sorted(set(chosen) - set(kexts))
    print(f"candidats absents du kernel 18.6 : {missing or 'aucun'}")

    # dépendances inverses
    rev = {b: [] for b in chosen}
    for bundle, info in kexts.items():
        if bundle in chosen:
            continue
        for lib in info["libs"]:
            if lib in chosen:
                rev[lib].append(bundle)
    blockers = {b: deps for b, deps in rev.items() if deps}
    print(f"kexts conservés dépendant d'un candidat (bloqueurs) : "
          f"{json.dumps(blockers) if blockers else 'aucun'}")

    print("\npersonalities des candidats :")
    for bundle in chosen:
        pers = kexts.get(bundle, {}).get("personalities", [])
        print(f"  {bundle.split('.')[-1]} ({len(pers)}) :")
        for p in pers[:5]:
            print(f"     provider={p['provider']} name-match={p['name_match']} class={p['class']}")

    # diff vs 16.6 : nouveaux kexts tvOS
    if k16:
        old = load_prelink(k16)
        new = sorted(set(kexts) - set(old))
        gone = sorted(set(old) - set(kexts))
        print(f"\nnouveaux kexts 18.6 (absents du 16.6) : {len(new)}")
        for b in new:
            pers = kexts[b]["personalities"]
            nm = [x for p in pers for x in p["name_match"]]
            print(f"  + {b}  pers={len(pers)} name-match={nm[:4]}")
        print(f"kexts 16.6 disparus en 18.6 : {len(gone)}")
        for b in gone:
            print(f"  - {b}")

    table = []
    for bundle in sorted(kexts):
        if bundle in REMOVE:
            table.append({"bundle": bundle, "action": "REMOVE", "raison": REMOVE[bundle]})
        elif bundle in OPTIONAL:
            table.append({"bundle": bundle, "action": "OPTIONAL", "raison": OPTIONAL[bundle]})
        else:
            table.append({"bundle": bundle, "action": "KEEP", "raison": ""})
    n_rm = sum(1 for t in table if t["action"] == "REMOVE")
    n_op = sum(1 for t in table if t["action"] == "OPTIONAL")
    print(f"\nrésumé : {len(table)} kexts = KEEP {len(table)-n_rm-n_op} + REMOVE {n_rm} + OPTIONAL {n_op}")

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "kext-table-22M84.json").write_text(json.dumps(table, indent=2) + "\n")
    print(f"table écrite : {out / 'kext-table-22M84.json'}")
    ok = not blockers and not missing
    print(f"verdict : {'OK — peeling faisable (mêmes 9 cibles que 16.6)' if ok else 'À REVOIR'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
