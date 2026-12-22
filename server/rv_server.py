"""PRUDP endpoint serving RMC calls.

Two instances run: the authentication server and the secure server. The secure
one validates the Kerberos ticket the client presents in its CONNECT packet.
Every payload is RC4'd with the default "CD&ML" key, fresh for each packet,
on both endpoints.

The console never pings on its own. It waits to hear from the server and drops
the connection after a minute or two of silence, so the server sends the pings.
"""
import os
import socket
import struct
import threading
import time
import traceback

from common import capture_file, hexdump, log
from kerberos import kerberos_decrypt
from prudp import (F_ACK, F_HAS_SIZE, F_NEED_ACK, F_RELIABLE, RC4, T_CONNECT, T_DATA,
                   T_DISCONNECT, T_PING, T_SYN, Packet, unwrap_payload, wrap_payload)

STREAM_KEY = b"CD&ML"
RESEND_AFTER = 1.0
MAX_RESENDS = 8
PING_INTERVAL = 5.0
CLIENT_TIMEOUT = 30.0


class Client:
    def __init__(self, addr, vports):
        self.addr = addr
        self.vports = vports              # (client, server)
        self.server_sig = struct.unpack("<I", os.urandom(4))[0] | 1
        self.client_sig = 0
        self.session = 0
        self.tx_seq = 1
        self.pending = {}                 # seq -> [raw, last_sent, resends]
        self.seen = set()
        self.use_size = False
        self.fragments = b""
        self.username = None
        self.pid = None
        self.user_key = None
        self.connected = False
        self.ping_seq = 0
        self.last_ping = 0.0
        self.last_heard = time.time()
        self.ping_answered = False


class RvServer:
    def __init__(self, bind_ip, port, access_key, services, secure=False, tickets=None):
        self.addr = (bind_ip, port)
        self.key_sum = sum(access_key.encode()) & 0xFF
        self.services = services
        self.secure = secure
        self.tickets = tickets
        self.tag = "secure" if secure else "auth"
        self.clients = {}                 # (address, client port) -> Client
        self.packet_log = capture_file("prudp_packets.log")
        self.log_lock = threading.Lock()

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(self.addr)
        threading.Thread(target=self._receive_loop, daemon=True).start()
        threading.Thread(target=self._resend_loop, daemon=True).start()
        threading.Thread(target=self._keepalive_loop, daemon=True).start()
        log(self.tag, "listening on udp %s:%d" % self.addr)


    def _trace(self, direction, addr, raw, p):
        line = "%s %s %s:%d %s src=%02x dst=%02x seq=%d len=%d" % (
            time.strftime("%H:%M:%S"), direction, addr[0], addr[1], p.name,
            p.src, p.dst, p.seq, len(raw))
        with self.log_lock:
            self.packet_log.write(line + "\n" + hexdump(raw) + "\n")
            self.packet_log.flush()

    def _send(self, c, p):
        raw = p.build(self.key_sum)
        self.sock.sendto(raw, c.addr)
        self._trace("TX", c.addr, raw, p)
        if p.type == T_DATA and p.flags & F_RELIABLE and not p.flags & F_ACK:
            c.pending[p.seq] = [raw, time.time(), 0]

    def _reply(self, c, req, ptype, flags, payload=b"", conn_sig=0):
        p = Packet()
        p.src, p.dst = req.dst, req.src
        p.type, p.flags = ptype, flags
        p.session = c.session
        p.signature = c.client_sig
        p.seq = req.seq
        if ptype in (T_SYN, T_CONNECT):
            p.conn_sig = conn_sig
        if ptype == T_DATA:
            p.fragment = 0
        p.payload = payload
        self._send(c, p)

    def _send_data(self, c, message):
        p = Packet()
        p.src, p.dst = c.vports[1], c.vports[0]
        p.type = T_DATA
        p.flags = F_RELIABLE | F_NEED_ACK | (F_HAS_SIZE if c.use_size else 0)
        p.session = c.session
        p.signature = c.client_sig
        p.seq = c.tx_seq
        p.fragment = 0
        p.payload = wrap_payload(message, RC4(STREAM_KEY))
        c.tx_seq += 1
        self._send(c, p)

    def _resend_loop(self):
        while True:
            time.sleep(0.25)
            now = time.time()
            for c in list(self.clients.values()):
                for seq, entry in list(c.pending.items()):
                    if now - entry[1] < RESEND_AFTER:
                        continue
                    if entry[2] >= MAX_RESENDS:
                        del c.pending[seq]
                        continue
                    entry[1], entry[2] = now, entry[2] + 1
                    try:
                        self.sock.sendto(entry[0], c.addr)
                    except OSError:
                        pass

    def _keepalive_loop(self):
        while True:
            time.sleep(1.0)
            now = time.time()
            for key, c in list(self.clients.items()):
                if not c.connected:
                    continue
                if now - c.last_heard > CLIENT_TIMEOUT:
                    self.clients.pop(key, None)
                    continue
                if now - c.last_ping < PING_INTERVAL:
                    continue
                c.last_ping = now
                c.ping_seq = (c.ping_seq + 1) & 0xFFFF
                p = Packet()
                p.src, p.dst = c.vports[1], c.vports[0]
                p.type, p.flags = T_PING, F_NEED_ACK
                p.session = c.session
                p.signature = c.client_sig
                p.seq = c.ping_seq
                try:
                    self._send(c, p)
                except OSError:
                    pass

    def _receive_loop(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except ConnectionResetError:      # ICMP port unreachable on Windows
                continue
            try:
                self._handle(data, addr)
            except Exception:
                log(self.tag, "error handling packet:\n" + traceback.format_exc())


    def _handle(self, data, addr):
        if len(data) < 11:                    # header + checksum; PINGs and ACKs are this small
            return
        p, _ = Packet.parse(data, self.key_sum)
        self._trace("RX", addr, data, p)
        # The game's main connection and its telemetry connection share one UDP
        # socket on the console; only the PRUDP port tells them apart.
        key = (addr, p.src)
        c = self.clients.get(key)
        if c:
            c.last_heard = time.time()

        if p.flags & F_ACK:
            if c and p.type == T_DATA:
                c.pending.pop(p.seq, None)
            elif c and p.type == T_PING and not c.ping_answered:
                c.ping_answered = True
                log(self.tag, "keepalive answered by %s:%d" % c.addr)
            return

        if p.type == T_SYN:
            c = self.clients[key] = Client(addr, (p.src, p.dst))
            self._reply(c, p, T_SYN, F_ACK, conn_sig=c.server_sig)
            return
        if c is None:
            return

        if p.type == T_CONNECT:
            c.client_sig = p.conn_sig
            c.session = p.session
            c.connected = True
            payload = self._accept_ticket(c, p.payload) if self.secure and p.payload else b""
            flags = F_ACK | (p.flags & F_HAS_SIZE if payload else 0)
            self._reply(c, p, T_CONNECT, flags, payload)
            return

        if p.type == T_PING:
            if p.flags & F_NEED_ACK:
                self._reply(c, p, T_PING, F_ACK)
            return

        if p.type == T_DISCONNECT:
            for _ in range(3):
                self._reply(c, p, T_DISCONNECT, F_ACK)
            self.clients.pop(key, None)
            return

        if p.type == T_DATA:
            if p.flags & F_NEED_ACK:
                self._reply(c, p, T_DATA, F_ACK)
            c.use_size = bool(p.flags & F_HAS_SIZE)
            if p.seq in c.seen:
                return
            c.seen.add(p.seq)
            plain, _ = unwrap_payload(p.payload, RC4(STREAM_KEY))
            c.fragments += plain
            if p.fragment:
                return
            message, c.fragments = c.fragments, b""
            self._dispatch(c, message)

    def _accept_ticket(self, c, payload):
        """Secure CONNECT payload: Buffer ticket + Buffer Kerberos(pid, cid, check).
        The server proves it read the ticket by answering check + 1."""
        inner, _ = unwrap_payload(payload, RC4(STREAM_KEY))
        try:
            length, = struct.unpack_from("<I", inner, 0)
            ticket = inner[4:4 + length]
            check_len, = struct.unpack_from("<I", inner, 4 + length)
            check = inner[8 + length:8 + length + check_len]
        except struct.error:
            log(self.tag, "malformed CONNECT payload")
            return b""

        record = self.tickets.lookup(ticket) if self.tickets else None
        if not record:
            log(self.tag, "unknown ticket from %s:%d" % c.addr)
            return b""
        pid, session_key = record
        plain, mac_ok = kerberos_decrypt(session_key, check)
        if not mac_ok or len(plain) < 12:
            log(self.tag, "ticket check failed for pid %#x" % pid)
            return b""

        c.pid = pid
        value, = struct.unpack_from("<I", plain, 8)
        log(self.tag, "pid %#x connected" % pid)
        return wrap_payload(struct.pack("<II", 4, (value + 1) & 0xFFFFFFFF), RC4(STREAM_KEY))


    def _dispatch(self, c, message):
        if len(message) < 13:
            return
        proto = message[4]
        if not proto & 0x80:
            return                            # a response from the client; the server never calls it
        proto &= 0x7F
        header = 5
        extended = None
        if proto == 0x7F:                     # extended id, used by the 5000+ Overlord protocols
            extended, = struct.unpack_from("<H", message, 5)
            header = 7
        call_id, method = struct.unpack_from("<II", message, header)
        params = message[header + 8:]
        protocol = extended if extended is not None else proto

        ok, data = self.services.handle(c, protocol, method, params)

        prefix = struct.pack("<BH", 0x7F, extended) if extended is not None else bytes([proto])
        if ok:
            body = prefix + struct.pack("<BII", 1, call_id, method | 0x8000) + data
        else:
            body = prefix + struct.pack("<BII", 0, data, call_id)
        self._send_data(c, struct.pack("<I", len(body)) + body)
