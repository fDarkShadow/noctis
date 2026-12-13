#!/usr/bin/env python3
"""Uebimiau Webmail mock — CVE-2009-3199 (inc/database/system_admin/admin.ucf disclosure).

UEBIMIAU_MODE:
  vuln      admin.ucf is served as "admin:<md5>" under /webmail.
  patched   inc/ is denied (403).
  catchall  every path returns the credential-looking line (control must expose it; clean).
  htmlhash  admin.ucf path returns an HTML page mentioning ":<32 hex>" mid-line (record anchor; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UEBIMIAU_MODE", "patched")
BASE = "/webmail"
REC = "admin:0123456789abcdef0123456789abcdef\n"
ADMIN = BASE + "/inc/database/system_admin/admin.ucf"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if MODE == "catchall":
            return self._send(200, REC)
        if path == ADMIN:
            if MODE == "vuln":
                return self._send(200, REC)
            if MODE == "htmlhash":
                return self._send(200, "<html><body>build:x token=a:0123456789abcdef0123456789abcdef end</body></html>", "text/html")
            return self._send(403, "Forbidden")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
