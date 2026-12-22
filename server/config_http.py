"""Stand-in for onlineconfigservice.ubi.com.

The game asks for its config with
    GET /OnlineConfigService.svc/GetOnlineConfigPSN?onlineConfigID=...&target=client&psnTicket=...
and expects a JSON array of {"Name": key, "Values": [strings]}.

Every request is written to captures/http_requests.log (with the PSN ticket
removed) so new endpoints are easy to spot.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from common import capture_file, log

_request_log = capture_file("http_requests.log")
_log_lock = threading.Lock()


def scrub(path):
    return re.sub(r"(psnTicket=)[^&]*", r"\1<removed>", path)


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/7.5"
    sys_version = ""
    config = {}

    def log_message(self, fmt, *args):
        pass

    def _record(self, body=b""):
        with _log_lock:
            _request_log.write("%s %s %s\n" % (self.client_address[0], self.command, scrub(self.path)))
            for key, value in self.headers.items():
                _request_log.write("  %s: %s\n" % (key, value))
            if body:
                _request_log.write(body[:4096].decode("latin-1") + "\n")
            _request_log.flush()

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._record()
        url = urlparse(self.path)
        if url.path.lower().startswith("/onlineconfigservice.svc/getonlineconfig"):
            query = {k.lower(): v[0] for k, v in parse_qs(url.query).items()}
            entries = [{"Name": key, "Values": values} for key, values in self.config.items()]
            self._send(200, json.dumps(entries, separators=(",", ":")).encode())
            log("http", "online config sent (id %s)" % query.get("onlineconfigid", "?"))
            return
        log("http", "unknown GET http://%s%s" % (self.headers.get("Host", "?"), scrub(self.path)))
        self._send(404, b"[]")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)
        log("http", "unknown POST http://%s%s" % (self.headers.get("Host", "?"), scrub(self.path)))
        self._send(404, b"[]")


def serve(bind_ip, port, config):
    Handler.config = config
    httpd = ThreadingHTTPServer((bind_ip, port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    log("http", "config service on http://%s:%d" % (bind_ip, port))
    return httpd
