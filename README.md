# iphone6-ios-port — Modern iOS on an iPhone 6 (n61, A8/T7000)

Target: a **classic iPhone 6** (iPhone7,2, A8/T7000, 16 GB), officially capped
at iOS 12.5.8. This repository is the working journal of a porting project:
**push a modern iOS onto unsupported hardware — or prove every wall, with
sources.**

Companion analyses live in `VERDICT-ios17.md` and `rapports/`; every claim in
them is backed by measurements (instruction counts, ABI checks, API queries)
rather than forum lore.

## Status

| Milestone | Verdict |
|---|---|
| **J2 — iOS 13.7 on the phone** | ✅ **boots and is usable** (2026-12-08) |
| Touch ID under 13.7 | ❌ sepOS 12.5.8 vs 13.7 userspace — one-generation ABI gap (physical limit of this port) |
| **J3 — iOS 16.7.16 (in progress)** | 🔄 tvOS 16.6 J42d kernel (Apple TV HD, A8) + iPhone 8 Plus D21 arm64 userspace — the recipe proven on n56 by [refract](https://github.com/CelestialSayuki/refract), being adapted to n61 |
| J4 — 18-class mix (YouTube criterion) | 📋 tvOS 18.2.1 J42d kernel + iPadOS 18.7.12 userspace → YouTube/YTM require ≥ iOS 17 |
| Literal iOS 17+ | ❌ PAC wall proven at instruction level (see `VERDICT-ios17.md`) |

What works under 13.7: display, touch, **Wi-Fi**, **audio** (audio tunings had
to be re-sourced from an IPSW after a stock boot purged them from the system
volume), **Apple activation**, App Store. Boot is **tethered** — the chain is
sent from the host at every power-on; without a host the phone falls back to
the stock iOS 12 system partition, which is never modified.

## Method

- Every wall is proven **at the instruction / dyld / ABI level**, with sources.
- Every flash write is preceded by a check of the exact expected value, with
  backup and readback.
- Everything is reproducible from this repository: reports, day-by-day logs,
  scripts, diffs.

## Contents

- `VERDICT-ios17.md` — the full round-1 verdict: why literal iOS 17 is a wall
  (PAC, 25,923,520 PAC instructions measured in the dyld shared cache), and
  the route that wins (kernel/userspace transplantation).
- `rapports/` — supporting research: measured PAC proofs, YouTube/YTM version
  requirements (the actual success criterion), analysis of the refract /
  OrchardLinux / HoolockLinux ecosystems, host go/no-go.
- `journal/` — day-by-day logs: J0 (host go/no-go), J1 (SSH ramdisk), J2 (the
  full 13.7 install, including five root-caused bugs fixed overnight).
- `outils/s5-surgery.py` — documented APFS surgery: removing a volume entry
  from the container superblock (Fletcher-64 checksum, backup, readback) to
  replace a Data volume whose key had been orphaned by keybag regeneration.
- `patches/n61-patcher-j2-fixes.diff` — our fixes to
  [n61-patcher](https://github.com/tlfares/n61-patcher) (GPL-3.0): audio
  tunings re-sourced from IPSW, Data-volume slice tolerance (s5/s6), fix for
  the BSD `cp -n` silently exiting 1 on skip, unit tests.
- `patches/pr24-n61-ios16.diff` — the n61 iOS 16.7.16 skeleton (refract PR#24
  by gieminhh), the starting point for J3.

## Caveats

- No Apple firmware is stored in this repository, and no device identifiers
  appear in the documents. IPSWs are fetched from ipsw.me.
- This project is not affiliated with Apple. Flash writes are at your own
  risk, on expendable hardware.

## License

Our additions: GPL-3.0, consistent with refract and n61-patcher, from which
this work derives.
