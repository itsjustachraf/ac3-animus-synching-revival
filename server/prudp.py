"""PRUDP v0 as used by AC3 on PS3 (the original Quazal layout, before NEX).

    src (u8) | dst (u8) | type+flags (u8) | session (u8) | signature (u32) | seq (u16)
    [SYN/CONNECT: connection signature u32] [DATA: fragment id u8]
    [HAS_SIZE: payload size u16] | payload | checksum (u8)

Ports are (stream type << 4 | port); the game talks to stream 3, port 1. The type
sits in the low 3 bits of the type/flags byte and the flags in the upper 5. The
checksum is seeded with the byte sum of the access key.

Payloads are a compression byte (0 = raw, otherwise zlib) followed by the data,
the whole thing RC4'd with a fresh cipher per packet.
"""
import struct
import zlib

T_SYN, T_CONNECT, T_DATA, T_DISCONNECT, T_PING = range(5)
TYPE_NAMES = ["SYN", "CONNECT", "DATA", "DISCONNECT", "PING", "T5", "T6", "T7"]
F_ACK, F_RELIABLE, F_NEED_ACK, F_HAS_SIZE = 1, 2, 4, 8


def checksum(key_sum, data):
    words = len(data) // 4
    total = sum(struct.unpack("<%dI" % words, data[:words * 4])) & 0xFFFFFFFF if words else 0
    return (key_sum + sum(data[words * 4:]) + sum(struct.pack("<I", total))) & 0xFF


class RC4:
    def __init__(self, key):
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def crypt(self, data):
        s, i, j = self.s, self.i, self.j
        out = bytearray(len(data))
        for n, byte in enumerate(data):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
        self.i, self.j = i, j
        return bytes(out)


class Packet:
    def __init__(self):
        self.src = self.dst = 0
        self.type = 0
        self.flags = 0
        self.session = 0
        self.signature = 0
        self.seq = 0
        self.conn_sig = None
        self.fragment = None
        self.payload = b""

    @property
    def name(self):
        names = ((F_ACK, "ACK"), (F_RELIABLE, "REL"), (F_NEED_ACK, "NEED_ACK"), (F_HAS_SIZE, "SIZE"))
        flags = "|".join(label for bit, label in names if self.flags & bit)
        return "%s[%s]" % (TYPE_NAMES[self.type], flags)

    @classmethod
    def parse(cls, data, key_sum):
        """Returns (packet, checksum_ok)."""
        p = cls()
        p.src, p.dst, type_flags, p.session, p.signature, p.seq = struct.unpack("<BBBBIH", data[:10])
        p.type, p.flags = type_flags & 7, type_flags >> 3
        pos = 10
        if p.type in (T_SYN, T_CONNECT):
            p.conn_sig, = struct.unpack_from("<I", data, pos)
            pos += 4
        if p.type == T_DATA:
            p.fragment = data[pos]
            pos += 1
        end = len(data) - 1
        if p.flags & F_HAS_SIZE:
            size, = struct.unpack_from("<H", data, pos)
            pos += 2
            end = min(end, pos + size)
        p.payload = data[pos:end]
        return p, checksum(key_sum, data[:-1]) == data[-1]

    def build(self, key_sum):
        type_flags = ((self.type & 7) | (self.flags << 3)) & 0xFF
        out = struct.pack("<BBBBIH", self.src, self.dst, type_flags, self.session,
                          self.signature, self.seq)
        if self.type in (T_SYN, T_CONNECT):
            out += struct.pack("<I", self.conn_sig or 0)
        if self.type == T_DATA:
            out += bytes([self.fragment or 0])
        if self.flags & F_HAS_SIZE:
            out += struct.pack("<H", len(self.payload))
        out += self.payload
        return out + bytes([checksum(key_sum, out)])


def unwrap_payload(raw, rc4):
    """Decrypt and decompress. Returns (data, compressed)."""
    plain = rc4.crypt(raw)
    if not plain:
        return b"", False
    if plain[0] == 0:
        return plain[1:], False
    try:
        return zlib.decompress(plain[1:]), True
    except zlib.error:
        return plain, False


def wrap_payload(data, rc4):
    return rc4.crypt(b"\x00" + data)
