#!/usr/bin/env python3
"""Finds the code that references a string in a PS3 PPU ELF, without IDA.

PPU code reaches data either through the TOC (lwz rX, off(r2)) or by building
the address with a lis/addi pair. This looks for both.

    python ps3_xref.py scimitar_final.elf "SandboxUrlPS3" 0x1e97ae0
"""
import struct
import sys


class Elf:
    def __init__(self, path):
        self.d = open(path, "rb").read()
        d = self.d
        assert d[:4] == b"\x7fELF" and d[4] == 2
        phoff, = struct.unpack(">Q", d[0x20:0x28])
        phentsize, phnum = struct.unpack(">HH", d[0x36:0x3A])
        self.segs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            ptype, flags, off, vaddr, paddr, filesz, memsz, align = struct.unpack(">IIQQQQQQ", d[o:o + 56])
            if ptype == 1 and filesz:
                self.segs.append((vaddr, off, filesz, flags))
        self.toc = self._find_toc()

    def off2va(self, off):
        for va, fo, sz, _ in self.segs:
            if fo <= off < fo + sz:
                return va + off - fo
        return None

    def va2off(self, va):
        for v, fo, sz, _ in self.segs:
            if v <= va < v + sz:
                return fo + va - v
        return None

    def code_segs(self):
        return [s for s in self.segs if s[3] & 1]

    def data_segs(self):
        return [s for s in self.segs if not s[3] & 1]

    def _find_toc(self):
        # entry point is an OPD descriptor: {func addr, toc}
        entry, = struct.unpack(">Q", self.d[0x18:0x20])
        o = self.va2off(entry)
        if o is None:
            return None
        func, toc = struct.unpack(">II", self.d[o:o + 8])
        return toc


def find_xrefs(elf, target_va):
    d = elf.d
    pat = struct.pack(">I", target_va)
    slots = []
    for va, fo, sz, _ in elf.data_segs():
        i = d.find(pat, fo, fo + sz)
        while i != -1:
            if i % 4 == 0:
                slots.append(elf.off2va(i))
            i = d.find(pat, i + 1, fo + sz)
    code_refs = []
    hi = (target_va + 0x8000) >> 16
    lo = target_va & 0xFFFF
    for va, fo, sz, _ in elf.code_segs():
        for i in range(fo, fo + sz - 3, 4):
            ins, = struct.unpack(">I", d[i:i + 4])
            op = ins >> 26
            ra = (ins >> 16) & 31
            simm = ins & 0xFFFF
            simm_s = simm - 0x10000 if simm & 0x8000 else simm
            if ra == 2 and op in (32, 58) and elf.toc:  # lwz / ld from TOC
                ea = (elf.toc + (simm_s & ~3 if op == 58 else simm_s)) & 0xFFFFFFFF
                if ea in slots:
                    code_refs.append((elf.off2va(i), "toc-load", ea))
            if op == 15 and ra == 0 and simm == (hi & 0xFFFF):  # lis rD, hi
                rd = (ins >> 21) & 31
                for j in range(i + 4, min(i + 40, fo + sz), 4):
                    ins2, = struct.unpack(">I", d[j:j + 4])
                    if ins2 >> 26 in (14, 32, 34, 40, 58) and (ins2 >> 16) & 31 == rd and ins2 & 0xFFFF == lo:
                        code_refs.append((elf.off2va(i), "lis/addi", None))
                        break
    return slots, code_refs


def main():
    elf = Elf(sys.argv[1])
    print(f"[*] TOC = {elf.toc:#x}" if elf.toc else "[*] TOC unknown")
    for arg in sys.argv[2:]:
        if arg.startswith("0x"):
            off = int(arg, 16)
        else:
            off = elf.d.find(arg.encode() + b"\0")
            if off < 0:
                print(f"[-] {arg!r} not found")
                continue
        va = elf.off2va(off)
        s = elf.d[off:elf.d.find(b"\0", off)].decode(errors="replace")
        slots, refs = find_xrefs(elf, va)
        print(f"\n== {s!r} file@{off:#x} va={va:#x}")
        print("   data slots:", ", ".join(hex(x) for x in slots[:10]) or "-")
        for cva, kind, slot in refs[:20]:
            print(f"   code {cva:#x} {kind}" + (f" slot={slot:#x}" if slot else ""))


if __name__ == "__main__":
    main()
