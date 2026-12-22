"""Answers the PS3's DNS queries for a few Ubisoft hosts with this PC's address.

Nothing has to change on the console: its UDP/53 queries are caught with
WinDivert, the relevant ones dropped, and a reply injected that appears to come
from whichever DNS server it asked. Everything else is passed through untouched.
"""
import threading

import pydivert

from common import build_udp, capture_file, log
from dns_server import build_reply, lookup, parse_query

class DnsHijack:
    def __init__(self, ps3_ip, ics_if, hosts):
        self.ps3_ip = ps3_ip
        self.ics_if = ics_if
        self.hosts = {h.lower(): ip for h, ip in hosts.items()}
        self.ident = 0x5100
        self.seen = set()
        self.query_log = capture_file("dns_queries.log")

    def start(self):
        self.inject = pydivert.WinDivert("false")
        self.inject.open()
        flt = "udp and udp.DstPort == 53 and ip.SrcAddr == %s" % self.ps3_ip
        # With Internet Connection Sharing the PS3's packets show up on the forward layer
        # when the DNS server is remote, and as inbound when it's this PC itself.
        for layer, f in ((pydivert.Layer.NETWORK_FORWARD, flt),
                         (pydivert.Layer.NETWORK, "inbound and " + flt)):
            threading.Thread(target=self._capture, args=(layer, f), daemon=True).start()
        log("dns", "answering %s for %s" % (", ".join(sorted(self.hosts)), self.ps3_ip))

    def _capture(self, layer, flt):
        try:
            with pydivert.WinDivert(flt, layer=layer, priority=10) as handle:
                for pkt in handle:
                    try:
                        if not self._handle(pkt):
                            handle.send(pkt)
                    except Exception as e:
                        log("dns", "error: %s" % e)
                        handle.send(pkt)
        except OSError as e:
            log("dns", "capture on %s unavailable: %s" % (layer.name, e))

    def _handle(self, pkt):
        query = parse_query(bytes(pkt.udp.payload))
        if not query:
            return False
        txid, flags, name, qtype, question = query
        target = lookup(self.hosts, name)

        if (name, qtype) not in self.seen:
            self.seen.add((name, qtype))
            self.query_log.write("%s type=%d -> %s\n" % (name, qtype, target or "passed"))
            self.query_log.flush()
            if target:
                log("dns", "%s -> %s" % (name, target))
        if not target:
            return False

        reply = build_reply(txid, flags, question, qtype, target)
        raw = build_udp(pkt.dst_addr, 53, self.ps3_ip, pkt.src_port, reply, self.ident)
        self.ident += 1
        self.inject.send(pydivert.Packet(raw, interface=(self.ics_if, 0),
                                         direction=pydivert.Direction.OUTBOUND),
                         recalculate_checksum=True)
        return True
