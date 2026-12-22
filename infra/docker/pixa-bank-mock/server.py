#!/usr/bin/env python3
"""Pixa Bank agence-ajax.php mock — CVE-2026-49491.

PIXA_MODE: vuln (quoted rib, 3 columns), patched (bound parameter), echo (another app printing the request back),
catchall (every path answers 200).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("PIXA_MODE", "patched")
MARKER = "CONCAT(CHAR(110,111,99,116),1337*3)"
UNION = re.compile(r"^0' UNION SELECT (.+) -- -$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        rib = parse_qs(self.rfile.read(n).decode()).get("rib", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>Sign in</html>")
        if self.path != "/agence-ajax.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "unknown account " + rib)
        m = UNION.match(rib)
        if MODE == "vuln" and m:
            if m.group(1) != ",".join([MARKER] * 3):
                return self._send(200, "The used SELECT statements have a different number of columns")
            return self._send(200, "<tr><td>noct4011</td><td>noct4011</td><td>noct4011</td></tr>")
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
