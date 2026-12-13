#!/usr/bin/env python3
# Mock for CVE-1999-0158 — Cisco PIX Firewall Manager backslash traversal.
#
# PFM_MODE
#   vuln    : "/..\pixfir~1\how_to_login.html" returns the help page.
#   patched : same request answers 404.
#   blanket : tarpit returning the page for every path except "/" (control must suppress it).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PFM_MODE", "patched")
PAGE = "<html><head><title>How to login</title></head><body>PIX Firewall Manager</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.replace("%5c", "\\").replace("%5C", "\\")
        if path == "/":
            self._send(200, "<html><title>PIX Firewall Manager</title></html>\n")
        elif MODE == "blanket":
            self._send(200, PAGE)
        elif MODE == "vuln" and path.lower() == "/..\\pixfir~1\\how_to_login.html":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
