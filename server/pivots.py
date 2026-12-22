"""Starts everything AC3 needs to bring Animus Synching back online.

  * DNS: answers the PS3's lookup of onlineconfigservice.ubi.com with this PC,
    either by catching it on a shared connection or as a small DNS server
  * HTTP: serves the game's online config, pointing it at the local servers
  * PRUDP: the authentication and secure servers the game logs into

Needs administrator rights (packet capture, or port 53). Use START_PIVOTS.bat.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import ROOT, ics_ifidx, log  # noqa: E402
from config_http import serve  # noqa: E402
from kerberos import SECURE_PID, TicketStore  # noqa: E402
from rv_server import RvServer  # noqa: E402
from services import Services  # noqa: E402


def load_config(path, ics_ip, port):
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)

    def fill(value):
        return str(value).replace("{ICS_IP}", ics_ip).replace("{RV_PORT}", str(port))

    online = {}
    for key, value in cfg["online_config"].items():
        values = value if isinstance(value, list) else [value]
        online[key] = [fill(v) for v in values]
    hosts = {host: fill(ip) for host, ip in cfg["dns_overrides"].items()}
    return online, hosts, cfg["access_key"]


def main():
    parser = argparse.ArgumentParser(description="AC3 Animus Synching server")
    parser.add_argument("--ps3", default="192.168.137.50", help="PS3 address on the shared network")
    parser.add_argument("--ics-ip", "--pc-ip", dest="ics_ip", default="192.168.137.1",
                        help="this PC's address as the PS3 sees it")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--port", type=int, default=21005, help="authentication server port (secure = +1)")
    parser.add_argument("--config", default=os.path.join(ROOT, "config", "pivots.json"))
    parser.add_argument("--no-dns", action="store_true",
                        help="don't intercept DNS (use this if your PS3 already resolves the host to this PC)")
    parser.add_argument("--dns-server", action="store_true",
                        help="run a DNS server on this PC instead; set it as the PS3's primary DNS "
                             "(for consoles on a normal router rather than a shared connection)")
    parser.add_argument("--upstream", default="1.1.1.1", help="where --dns-server forwards other lookups")
    args = parser.parse_args()

    online, hosts, access_key = load_config(args.config, args.ics_ip, args.port)

    tickets = TicketStore()
    secure_port = args.port + 1
    secure_url = "prudps:/address=%s;port=%d;CID=1;PID=%d;sid=1;stream=3;type=2" % (
        args.ics_ip, secure_port, SECURE_PID)
    services = Services(tickets, secure_url)

    serve(args.ics_ip, args.http_port, online)
    RvServer(args.ics_ip, args.port, access_key, services).start()
    RvServer(args.ics_ip, secure_port, access_key, services, secure=True, tickets=tickets).start()

    if args.dns_server:
        from dns_server import DnsServer
        DnsServer(args.ics_ip, hosts, args.upstream).start()
    elif not args.no_dns:
        from dns_hijack import DnsHijack
        DnsHijack(args.ps3, ics_ifidx(args.ics_ip), hosts).start()

    log("main", "ready - start AC3 and open Animus Synching")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log("main", "stopped")


if __name__ == "__main__":
    main()
