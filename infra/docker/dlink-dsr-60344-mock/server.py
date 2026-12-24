#!/usr/bin/env python3
"""D-Link DSR platform.cgi (CVE-2025-60344). Modes (DSR_MODE): vuln, patched (login page again), other (another
router that serves the file), catchall (DSR login page, every POST returns a passwd file)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DSR_MODE", "patched")
TITLE = "Acme Router" if MODE == "other" else "D-Link : Unified Services Router"
LOGIN = f"<html><head><title>{TITLE}</title></head><body>DSR-250N</body></html>"
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99::/:/bin/false\n"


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
        if self.path == "/scgi-bin/platform.cgi":
            self._send(200, LOGIN)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        fields = dict(p.split("=", 1) for p in body.split("&") if "=" in p)
        page = unquote(fields.get("thispage", "")).split("\x00")[0]
        if self.path != "/scgi-bin/platform.cgi":
            self._send(404, "Not Found")
        elif MODE == "catchall" or (MODE in ("vuln", "other") and page.endswith("etc/passwd")):
            self._send(200, PASSWD, "text/plain")
        else:
            self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
