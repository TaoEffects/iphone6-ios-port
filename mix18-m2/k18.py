#!/usr/bin/env python3
"""k18 — socle M2 mix18 : lecture/écriture Mach-O kernelcache + asm + caves (stdlib pur).

Port autonome (M2) des sémantiques refract (patches/n56/shared/impl/common/macho.py
Kernel + core/assembly.py assemble + sep_support.allocate). M3 : remplacer par les
originaux dans patches/n56/ios18/impl/kc/ (même signatures).

Adresses : les contrats 18 utilisent le domaine complet 0xfffffff0xxxxxxxx (unslid).
"""
import struct
import subprocess
import sys
from pathlib import Path

K = 0xFFFFFFF000000000
MASK64 = (1 << 64) - 1


class Kernel:
    """Kernelcache arm64 : segments + sections + read/offset. data modifiable in place."""

    def __init__(self, path):
        self.path = Path(path)
        self.data = bytearray(self.path.read_bytes())
        if struct.unpack_from("<I", self.data, 0)[0] != 0xFEEDFACF:
            raise ValueError("not arm64 macho")
        n, size = struct.unpack_from("<II", self.data, 16)
        p = 32
        self.segs = []
        for _ in range(n):
            cmd, length = struct.unpack_from("<II", self.data, p)
            if cmd == 0x19:
                name = bytes(self.data[p + 8:p + 24]).rstrip(b"\0").decode()
                vm, vs, fo, fs, maxp, initp, nsects, flags = struct.unpack_from("<QQQQiiII", self.data, p + 24)
                sections = []
                for i in range(nsects):
                    q = p + 72 + i * 80
                    sect = bytes(self.data[q:q + 16]).rstrip(b"\0").decode()
                    svm, ssize = struct.unpack_from("<QQ", self.data, q + 32)
                    sfo = struct.unpack_from("<I", self.data, q + 48)[0]
                    sections.append(dict(name=sect, addr=svm, size=ssize, offset=sfo))
                self.segs.append(dict(name=name, vm=vm, vs=vs, fo=fo, fs=fs,
                                       maxp=maxp, prot=initp, nsects=nsects, cmd_at=p,
                                       sections=sections))
            p += length
        if p != 32 + size:
            raise ValueError("load-command size mismatch")

    # ------------------------------------------------------------- adressage
    def seg_of(self, va):
        for s in self.segs:
            if s["vm"] <= va and va < s["vm"] + s["fs"]:
                return s
        raise ValueError(f"not file-backed: {va:#x}")

    def offset(self, va, size=1):
        s = self.seg_of(va)
        if va + size > s["vm"] + s["fs"]:
            raise ValueError(f"range out of segment: {va:#x}+{size:#x}")
        return s["fo"] + va - s["vm"]

    def read(self, va, size):
        off = self.offset(va, size)
        return bytes(self.data[off:off + size])

    def word(self, va):
        return struct.unpack_from("<I", self.data, self.offset(va, 4))[0]

    def write(self, va, blob):
        self.data[self.offset(va, len(blob)):self.offset(va, len(blob)) + len(blob)] = blob

    # ------------------------------------------------------------- caves
    def exec_segs(self, name="__PLK_TEXT_EXEC"):
        return [s for s in self.segs if s["name"] == name and s["fs"] and (s["prot"] & 4)]

    def scan_zero(self, host, size, claims=(), lo=None, align=16):
        """Premier créneau [lo..] tout-zéro ≥ size dans host, hors claims, aligné."""
        for s in self.exec_segs(host):
            start = lo or (s["vm"] + (s["cmd_at"] and 0 or 0))
            base = s["vm"]
            blob = bytes(self.data[s["fo"]:s["fo"] + s["fs"]])
            if lo is not None:
                if not base <= lo < base + s["fs"]:
                    continue
                blob = blob[lo - base:]
            i = 0
            while i < len(blob):
                if blob[i] == 0:
                    j = i
                    while j < len(blob) and blob[j] == 0:
                        j += 1
                    a = (base + i + align - 1) & ~(align - 1)
                    b = base + j
                    if a + size <= b and not any(a < hi and lo2 < a + size for lo2, hi in claims):
                        return a
                    i = j
                else:
                    i += 1
        raise ValueError(f"no zero cave ≥ {size:#x} in {host}")


# ------------------------------------------------------------------ asm
def assemble(source, output):
    """cc -target aarch64-none-elf -c → (code .text, labels). Port de core/assembly.py."""
    subprocess.run(["cc", "-target", "aarch64-none-elf", "-c", "-x", "assembler-with-cpp",
                    str(source), "-o", str(output)], check=True)
    obj = output.read_bytes()
    section_offset = struct.unpack_from("<Q", obj, 40)[0]
    section_size, count, names_index = struct.unpack_from("<HHH", obj, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", obj, section_offset + i * section_size)
                for i in range(count)]
    names = sections[names_index]
    names_blob = obj[names[4]:names[4] + names[5]]
    text_index, text = next((i, s) for i, s in enumerate(sections)
                            if names_blob[s[0]:].split(b"\0")[0] == b".text")
    if any(s[1] == 4 and s[7] == text_index and s[5] for s in sections):
        raise ValueError("ARM64 assembly has unresolved relocations")
    code = bytearray(obj[text[4]:text[4] + text[5]])
    table = next(s for s in sections if s[1] == 2)
    strings = obj[sections[table[6]][4]:sections[table[6]][4] + sections[table[6]][5]]
    labels = {}
    for off in range(table[4], table[4] + table[5], 24):
        name, _, _, section, value, _ = struct.unpack_from("<IBBHQQ", obj, off)
        if section == text_index:
            labels[strings[name:].split(b"\0")[0].decode()] = value
    return bytearray(code), labels


def assemble_with_constants(source_path, work, constants):
    """Génère le .S avec .equ injectés (méthode sep_support.assemble_sep 16)."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    generated = work / (source_path.stem + ".generated.S")
    generated.write_text(
        "".join(f".equ {name.upper()}, {value:#x}\n" for name, value in constants.items())
        + source_path.read_text())
    code, labels = assemble(generated, work / (source_path.stem + ".o"))
    return code, {n.lstrip("_"): v for n, v in labels.items() if not n.startswith("$")}


# ------------------------------------------------------------------ encodages
def branch(address, target, link=False):
    delta = target - address
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError(f"branch out of range: {address:#x}->{target:#x}")
    return (0x94000000 if link else 0x14000000) | ((delta >> 2) & 0x3FFFFFF)


def adrp_add_for(pc, rd, target):
    pages = (((target & ~0xFFF) - (pc & ~0xFFF)) >> 12) & 0x1FFFFF
    return (0x90000000 | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5) | rd,
            0x91000000 | ((target & 0xFFF) << 10) | (rd << 5) | rd)


def movz_movk_for(rd, value):
    return (0x52800000 | ((value & 0xFFFF) << 5) | rd,
            0x72A00000 | ((value >> 16) << 5) | rd)


def fix_call(code, labels, name, base, target, link=True):
    """nop → b/bl target (relocation de cave, méthode fix_call 16)."""
    at = labels[name]
    if struct.unpack_from("<I", code, at)[0] != 0xD503201F:
        raise ValueError(f"relocation placeholder is not NOP: {name}")
    struct.pack_into("<I", code, at, branch(base + at, target, link))


def claims_ok(claims, lo, hi):
    return not any(lo < c_hi and c_lo < hi for c_lo, c_hi in claims)
