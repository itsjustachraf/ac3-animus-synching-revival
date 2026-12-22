"""Quazal DDL serialization (little-endian, strings are u16 length incl. NUL)."""
import struct


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def _unpack(self, fmt):
        value, = struct.unpack_from(fmt, self.data, self.pos)
        self.pos += struct.calcsize(fmt)
        return value

    def u8(self):
        return self._unpack("<B")

    def u16(self):
        return self._unpack("<H")

    def u32(self):
        return self._unpack("<I")

    def u64(self):
        return self._unpack("<Q")

    def f32(self):
        return self._unpack("<f")

    def string(self):
        n = self.u16()
        raw = self.data[self.pos:self.pos + n]
        self.pos += n
        return raw.rstrip(b"\0").decode("utf-8", "replace")

    def buffer(self):
        n = self.u32()
        raw = self.data[self.pos:self.pos + n]
        self.pos += n
        return raw

    def remaining(self):
        return len(self.data) - self.pos


class Writer:
    def __init__(self):
        self.buf = bytearray()

    def _pack(self, fmt, value):
        self.buf += struct.pack(fmt, value)
        return self

    def u8(self, v):
        return self._pack("<B", v)

    def u32(self, v):
        return self._pack("<I", v)

    def u64(self, v):
        return self._pack("<Q", v)

    def f32(self, v):
        return self._pack("<f", v)

    def string(self, s):
        encoded = s.encode() + b"\0"
        self.buf += struct.pack("<H", len(encoded)) + encoded
        return self

    def buffer(self, data):
        self.buf += struct.pack("<I", len(data)) + data
        return self

    def bytes(self):
        return bytes(self.buf)
