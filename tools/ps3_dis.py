#!/usr/bin/env python3
"""Disassembles a few instructions around an address in a PS3 PPU ELF and
labels any string the code loads.

    python ps3_dis.py scimitar_final.elf 0x21ed7c [before] [after]
"""
import os
import re
import struct
import sys

import capstone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ps3_xref import Elf  # noqa: E402


def cstr(elf, va):
    o = elf.va2off(va)
    if o is None:
        return None
    e = elf.d.find(b"\0", o, o + 200)
    if e <= o:
        return None
    s = elf.d[o:e]
    if all(32 <= c < 127 for c in s) and len(s) >= 3:
        return s.decode()
    return None


def main():
    elf = Elf(sys.argv[1])
    va = int(sys.argv[2], 16)
    before = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x40
    after = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x80
    md = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
    start = va - before
    o = elf.va2off(start)
    code = elf.d[o:o + before + after]
    regs = {}
    for ins in md.disasm(code, start):
        note = ""
        m = re.match(r"r(\d+), (-?0x[0-9a-f]+|-?\d+)$", ins.op_str)
        if ins.mnemonic == "lis" and m:
            regs[int(m.group(1))] = (int(m.group(2), 0) & 0xFFFF) << 16
        m2 = re.match(r"r(\d+), r(\d+), (-?0x[0-9a-f]+|-?\d+)$", ins.op_str)
        if ins.mnemonic in ("addi", "ori") and m2 and int(m2.group(2)) in regs:
            imm = int(m2.group(3), 0)
            v = (regs[int(m2.group(2))] + imm) & 0xFFFFFFFF if ins.mnemonic == "addi" else regs[int(m2.group(2))] | imm
            s = cstr(elf, v)
            note = f"  ; {v:#x}" + (f' "{s}"' if s else "")
            regs[int(m2.group(1))] = v
        if ins.mnemonic == "lwz" and "(r2)" in ins.op_str and elf.toc:
            d = int(ins.op_str.split(", ")[1].split("(")[0], 0)
            slot = elf.toc + d
            so = elf.va2off(slot)
            if so is not None:
                p, = struct.unpack(">I", elf.d[so:so + 4])
                s = cstr(elf, p)
                note = f"  ; toc[{slot:#x}]={p:#x}" + (f' "{s}"' if s else "")
        mark = "=>" if ins.address == va else "  "
        print(f"{mark}{ins.address:08x}: {ins.mnemonic:8} {ins.op_str}{note}")


if __name__ == "__main__":
    main()
