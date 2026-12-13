#!/usr/bin/env python3
"""Orion Application Server mock (CVE-2009-4493).

Only the Server header matters: Orion answers `Server: Orion/<version>`. Vuln mode
advertises 2.0.7 (last affected), patched mode 2.0.8.
ORION_VERSION overrides the advertised version to exercise the comparison.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ORION_MODE", "patched") == "vuln"
VERSION = os.environ.get("ORION_VERSION") or ("2.0.7" if VULN_MODE else "2.0.8")
DECOY = os.environ.get("ORION_DECOY") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "Orion/%s" % VERSION if not DECOY else "Apache/2.4.58"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            # decoy: a page body naming Orion/0.93 must never be matched
            self._send(200, "<html><body>Orion/1.0.0 notes</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
