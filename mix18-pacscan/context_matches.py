#!/usr/bin/env python3
"""context_matches.py — statut code-vs-donnée de chaque match PAC dans __text.

Pour chaque match (dylib, vmaddr) du TSV de locate_matches (section __TEXT,__text) :
  1. désassemble toute la section __text avec `otool -tV` (une fois par dylib) ;
  2. extrait les lignes [vmaddr-0x20, vmaddr+0x20] ;
  3. classe la zone : POOL si ≥3 `.long` dans la fenêtre (table de constantes
     référencée par ldr literal — jamais branchée), CODE sinon ;
  4. rapporte aussi si la mnémonique PAC apparaît dans le FLUX décodé au
     voisinage (elle apparaît par construction à l'adresse alignée).

Usage: context_matches.py <detail.tsv> <dylib_root> <out_context.tsv>
"""
import os
import subprocess
import sys

W = 8  # fenêtre : instructions avant/après


def main():
    tsv, root, out = sys.argv[1], sys.argv[2], sys.argv[3]
    want = {}
    with open(tsv) as f:
        next(f)
        for line in f:
            dylib, mn, cl, sect, vmaddr, mot = line.rstrip("\n").split("\t")
            if sect == "__TEXT,__text":
                want.setdefault(dylib, []).append((mn, cl, int(vmaddr, 16), mot))

    rows = []
    for dylib, matches in sorted(want.items()):
        p = os.path.join(root, dylib)
        # otool -tV : adresses tab + mnémonique
        try:
            dis = subprocess.run(["otool", "-tV", p], capture_output=True,
                                 text=True, check=True).stdout.splitlines()
        except subprocess.CalledProcessError as e:
            print(f"# otool échoué {dylib}: {e}", file=sys.stderr)
            continue
        # index des adresses
        idx = {}
        lines = []
        for ln in dis:
            ln = ln.rstrip()
            if len(ln) > 8 and ln[0] in "0123456789abcdef" and "\t" in ln:
                try:
                    a = int(ln.split("\t")[0], 16)
                except ValueError:
                    continue
                idx[a] = len(lines)
                lines.append((a, ln))
        for mn, cl, vmaddr, mot in sorted(matches, key=lambda m: m[2]):
            # ligne exacte de l'adresse
            i = idx.get(vmaddr)
            if i is None:
                # adresse non alignée au flux ? chercher l'instruction qui la contient
                rows.append((dylib, mn, cl, f"{vmaddr:x}", mot,
                             "HORS-FLUX (pas d'instruction décodée à cette adresse)", ""))
                continue
            lo, hi = max(0, i - W), min(len(lines), i + W + 1)
            window = lines[lo:hi]
            nlong = sum(1 for _, ln in window if "\t.long\t" in ln or ln.endswith("\t.long") or "\t.long" in ln)
            ri = i - lo
            near = " | ".join(ln.split("\t", 1)[1].strip() for _, ln in window[max(0, ri - 4):ri + 5])
            verdict = f"POOL ({nlong}/{len(window)} .long dans la fenêtre)"
            if nlong < 3:
                verdict = f"À INSPECTER ({nlong}/{len(window)} .long)"
            rows.append((dylib, mn, cl, f"{vmaddr:x}", mot, verdict, near))

    with open(out, "w") as f:
        f.write("dylib\tmnemo\tclasse\tvmaddr\tmot\tverdict\tcontexte(-4..+4)\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    # résumé
    verdicts = {}
    for r in rows:
        v = "POOL" if r[5].startswith("POOL") else ("HORS-FLUX" if r[5].startswith("HORS") else "INSPECTER")
        verdicts[v] = verdicts.get(v, 0) + 1
    print(f"{len(rows)} matches __text analysés :", verdicts)
    for r in rows:
        if not (r[5].startswith("POOL") or r[5].startswith("HORS")):
            print("===", r[0], r[1], r[3], r[5])
            print("   ", r[6][:400])
    return 0


if __name__ == "__main__":
    sys.exit(main())
