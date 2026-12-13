#!/usr/bin/env python3
"""Boa web server mock (CVE-2009-4496).

Only the Server header matters: Boa answers `Server: Boa/<version>`. Vuln mode
advertises 0.94.14rc21 (last affected), patched mode the final 0.94.14.
BOA_VERSION overrides the advertised version to exercise the comparison.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("BOA_MODE", "patched") == "vuln"
VERSION = os.environ.get("BOA_VERSION") or ("0.94.14rc21" if VULN_MODE else "0.94.14")
DECOY = os.environ.get("BOA_DECOY") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "Boa/%s" % VERSION if not DECOY else "Apache/2.4.58"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            # decoy: a page body naming Boa/0.93 must never be matched
            self._send(200, "<html><body>Boa/0.93.15 notes</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
