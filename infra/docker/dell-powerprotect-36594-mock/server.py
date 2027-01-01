#!/usr/bin/env python3
"""DD System Manager mock (CVE-2025-36594). DDP_MODE picks the announced DD OS version; other is another product
and echo answers every path with the login page."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DDP_MODE", "patched")
VERSIONS = {"vuln": "8.3.0.15-1100000", "patched": "8.3.1.0-1100000", "lts24_vuln": "7.13.1.25-1", "lts24_fixed": "7.13.1.30-1",
            "lts23_vuln": "7.10.1.60-1", "lts23_fixed": "7.10.1.70-1", "old": "7.7.0.9-1", "echo": "8.0.0.0-1",
            "fr_vuln": "8.1.0.10-1", "fr_fixed": "8.3.0.10-1", "lts23_old": "7.10.1.50-1",
            "lts24_fixed40": "7.13.1.40-1", "v84": "8.4.0.0-1", "v85": "8.5.0.0-1", "lts25_fixed": "8.3.1.10-1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        login = ('<html><head><title>DD System Manager</title></head><body><script>var cfg = {"appVersion": "%s"};'
                 '</script></body></html>') % VERSIONS.get(MODE, "")
        if MODE == "echo":
            return self._send(200, login)
        if MODE == "other":
            return self._send(200, '<html><body>Portal<script>var c = {"appVersion": "8.0.0.0"};</script></body></html>')
        if path == "/":
            return self._send(200, "<html><head><title>PowerProtect DD System Manager</title></head>"
                                   "<body>Redirecting to PowerProtect DD System Manager</body></html>")
        if path == "/ddem/login/":
            return self._send(200, login)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
