#!/usr/bin/env python3
"""Dis 22M84 — capstone CLI (venv refract). Usage:
   disas.py <kernel.raw> <hex-va> [<size-or-end-hex>]
Adresses unslid (0xfffffff0xxxxxxxx ou tronquées 0x06xxxxxx acceptées)."""
import struct
import sys

import capstone

K = 0xFFFFFFF000000000


class RawKernel:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        if struct.unpack_from("<I", self.data, 0)[0] != 0xFEEDFACF:
            raise ValueError("not arm64 macho")
        self.secs = []
        n = struct.unpack_from("<I", self.data, 16)[0]
        p = 32
        for _ in range(n):
            cmd, length = struct.unpack_from("<II", self.data, p)
            if cmd == 0x19:
                seg = self.data[p+8:p+24].rstrip(b"\0").decode()
                nsects = struct.unpack_from("<I", self.data, p + 64)[0]
                q = p + 72
                for _ in range(nsects):
                    sect = self.data[q:q+16].rstrip(b"\0").decode()
                    svm, ssize = struct.unpack_from("<QQ", self.data, q + 32)
                    sfo = struct.unpack_from("<I", self.data, q + 48)[0]
                    self.secs.append((seg, sect, svm, ssize, sfo))
                    q += 80
            p += length

    def off(self, va):
        va &= ~K if va & K else ~0
        for seg, sect, svm, ssize, sfo in self.secs:
            if svm - K <= va < svm - K + ssize:
                return sfo + va - (svm - K)
        raise ValueError(hex(va))

    def read(self, va, size):
        return self.data[self.off(va):self.off(va) + size]


def va_of(x):
    x = int(x, 16)
    return x - K if x & K == K else (x | K if x < 0x10000000 else x)


def main():
    k = RawKernel(sys.argv[1])
    va = va_of(sys.argv[2])
    if len(sys.argv) > 3:
        arg = int(sys.argv[3], 16)
        size = (arg - va) if arg > va else arg
    else:
        size = 0x100
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    code = k.read(va, size)
    for i in md.disasm(code, va):
        tgt = ""
        if i.mnemonic in ("b", "bl") and i.op_str.startswith("#"):
            tgt = f"   ; -> {int(i.op_str[1:], 16) & 0xFFFFFFFFFF:#x}"
        raw = i.bytes.hex()
        print(f"{i.address:#012x}  {raw:9s} {i.mnemonic:9s} {i.op_str}{tgt}")


if __name__ == "__main__":
    main()
