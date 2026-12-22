"""Logging and small network helpers shared by the servers."""
import os
import socket
import struct
import subprocess
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPTURE_DIR = os.environ.get("PIVOTS_CAPTURE_DIR") or os.path.join(ROOT, "captures")
os.makedirs(CAPTURE_DIR, exist_ok=True)

_lock = threading.Lock()
_run_log = open(os.path.join(CAPTURE_DIR, "pivots_run.log"), "a", encoding="utf-8")


def log(tag, message):
    line = "%s [%s] %s" % (time.strftime("%H:%M:%S"), tag, message)
    with _lock:
        print(line, flush=True)
        _run_log.write(line + "\n")
        _run_log.flush()


def capture_file(name):
    return open(os.path.join(CAPTURE_DIR, name), "a", encoding="utf-8")


def ics_ifidx(ics_ip):
    """Windows interface index of the adapter that owns the shared-network address."""
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command", "(Get-NetIPAddress -IPAddress %s).InterfaceIndex" % ics_ip],
        capture_output=True, text=True).stdout.strip()
    if not out:
        raise RuntimeError("no adapter has %s - is Internet Connection Sharing enabled?" % ics_ip)
    return int(out.splitlines()[0])


def _ones_complement(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_udp(src_ip, src_port, dst_ip, dst_port, payload, ident=0):
    udp_len = 8 + len(payload)
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, ident & 0xFFFF, 0, 64, 17, 0,
                            socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip_header = ip_header[:10] + struct.pack("!H", _ones_complement(ip_header)) + ip_header[12:]
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 17, udp_len)
    udp_header = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    udp_sum = _ones_complement(pseudo + udp_header + payload) or 0xFFFF
    return ip_header + struct.pack("!HHHH", src_port, dst_port, udp_len, udp_sum) + payload


def hexdump(data, width=16):
    lines = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = " ".join("%02x" % b for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append("  %04x  %-*s  %s" % (offset, width * 3, hex_part, text))
    return "\n".join(lines)
