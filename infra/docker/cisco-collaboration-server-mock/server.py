#!/usr/bin/env python3
# Mock for CVE-2010-0642 — Cisco Collaboration Server 5 JHTML source disclosure.
#
# CISCOCS_MODE
#   vuln    : a .jhtml path ending in %00 returns the page source (existing pages only).
#   patched : the %00 request is rejected (404).
#   blanket : every .jhtml path (any suffix, even absent pages) returns source.
from http.server import BaseHTTPRequestHandler, HTTPServer
import os

from mocklib import serve

MODE = os.environ.get("CISCOCS_MODE", "patched")
LOGIN = "/webline/html/admin/wcs/LoginPage.jhtml"
HTML = "<html><head><title>Login</title></head><body><h1>Cisco Administration Log In</h1></body></html>"
SRC = (
    "<java>\nimport com.cisco.wcs.AdminDBAuthHelper;\n"
    "out.println(\"<html><body>Cisco Administration Log In</body></html>\");\n</java>\n"
)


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
        p = self.path
        if MODE == "blanket" and ".jhtml" in p:
            self._send(200, SRC, "text/plain")
        elif MODE == "vuln" and p == LOGIN + "%00":
            self._send(200, SRC, "text/plain")
        elif p.split("?")[0] == LOGIN:
            self._send(200, HTML)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
