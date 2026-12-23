#!/usr/bin/env python3
"""D-Link DAP-1360 ping diagnostic mock (CVE-2026-95675).

DAP1360_MODE: vuln, patched (address validated), reflect (stores the request
text unexecuted), other (404 everywhere).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DAP1360_MODE", "patched")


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

    result = "PING 127.0.0.1: 56 data bytes\n"

    def do_GET(self):
        if MODE != "other" and self.path == "/var/tmp/test_ping":
            return self._send(200, Handler.result, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "other" or self.path != "/apply.cgi?formSystemCheck":
            return self._send(404, "Not found")
        if form.get("ping_type") != ["v4"]:
            return self._send(200, "<html>ok</html>")
        value = form.get("ipv4_ping", [""])[0]
        if MODE == "vuln":
            m = re.search(r";echo (NOCTIS)\$\(\((\d+)\*(\d+)\)\)$", value)
            if m:
                Handler.result = "%s%d -c 2\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))
        elif MODE == "reflect":
            Handler.result = value + "\n"
        self._send(200, "<html>ok</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
