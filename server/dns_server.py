"""A tiny DNS server for consoles that sit on a normal router.

Point the PS3's primary DNS at this PC. Lookups for the overridden Ubisoft hosts
are answered with this PC's address. Other A lookups go through this PC's own
resolver, so it works on any network the PC itself can browse, even ones that
block DNS to public resolvers. Anything else is forwarded upstream.
"""
import socket
import struct
import threading

from common import capture_file, log

QTYPE_A = 1


def parse_query(payload):
    """Returns (txid, flags, name, qtype, question bytes) or None."""
    if len(payload) < 12:
        return None
    txid, flags, questions = struct.unpack("!HHH", payload[:6])
    if flags & 0x8000 or questions != 1:
        return None
    pos, labels = 12, []
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:
            return None
        labels.append(payload[pos + 1:pos + 1 + length].decode("ascii", "replace"))
        pos += 1 + length
    if pos + 4 > len(payload):
        return None
    qtype, = struct.unpack_from("!H", payload, pos)
    return txid, flags, ".".join(labels).lower(), qtype, payload[12:pos + 4]


def build_reply(txid, flags, question, qtype, ip, rcode=0):
    """ip may be one address or a list of them."""
    ips = [ip] if isinstance(ip, str) else list(ip)
    answers = b""
    if qtype == QTYPE_A:
        for addr in ips:
            answers += b"\xc0\x0c" + struct.pack("!HHIH", QTYPE_A, 1, 60, 4) + bytes(map(int, addr.split(".")))
    # Anything other than A (e.g. AAAA) gets an empty NOERROR so the client falls back to IPv4.
    count = len(ips) if qtype == QTYPE_A else 0
    header = struct.pack("!HHHHHH", txid, 0x8080 | (flags & 0x0100) | rcode, 1, count, 0, 0)
    return header + question + answers


def lookup(hosts, name):
    if name in hosts:
        return hosts[name]
    for host, ip in hosts.items():
        if host.startswith("*.") and name.endswith(host[1:]):
            return ip
    return None


class DnsServer:
    def __init__(self, bind_ip, hosts, upstream="1.1.1.1", port=53):
        self.bind_ip = bind_ip
        self.port = port
        self.hosts = {h.lower(): ip for h, ip in hosts.items()}
        self.upstream = upstream
        self.seen = set()
        self.query_log = capture_file("dns_queries.log")

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind((self.bind_ip, self.port))
        except OSError as e:
            raise SystemExit("can't use port %d on %s (%s). Is another DNS server running, "
                             "e.g. Internet Connection Sharing? Then you don't need --dns-server."
                             % (self.port, self.bind_ip, e))
        threading.Thread(target=self._serve, daemon=True).start()
        log("dns", "DNS server on %s:%d, forwarding to %s" % (self.bind_ip, self.port, self.upstream))

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                continue
            query = parse_query(data)
            target = lookup(self.hosts, query[2]) if query else None
            if query and (query[2], query[3]) not in self.seen:
                self.seen.add((query[2], query[3]))
                self.query_log.write("%s type=%d -> %s\n" % (query[2], query[3], target or "forwarded"))
                self.query_log.flush()
                if target:
                    log("dns", "%s -> %s" % (query[2], target))
            if target:
                txid, flags, _, qtype, question = query
                self.sock.sendto(build_reply(txid, flags, question, qtype, target), addr)
            elif query and query[3] == QTYPE_A:
                threading.Thread(target=self._resolve, args=(query, addr), daemon=True).start()
            else:
                threading.Thread(target=self._forward, args=(data, addr), daemon=True).start()

    def _resolve(self, query, addr):
        txid, flags, name, qtype, question = query
        try:
            reply = build_reply(txid, flags, question, qtype, socket.gethostbyname_ex(name)[2])
        except OSError:
            reply = build_reply(txid, flags, question, qtype, [], rcode=3)    # NXDOMAIN
        self.sock.sendto(reply, addr)

    def _forward(self, data, addr):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
            up.settimeout(3)
            try:
                up.sendto(data, (self.upstream, 53))
                answer, _ = up.recvfrom(4096)
            except OSError:
                return
        self.sock.sendto(answer, addr)
