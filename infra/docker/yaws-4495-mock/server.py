#!/usr/bin/env python3
"""Yaws web server mock (CVE-2009-4495).

Only the Server header matters: Yaws answers `Server: Yaws/<version> Yet Another Web Server`. Vuln mode
advertises 1.85 (last affected), patched mode 1.86.
YAWS_VERSION overrides the advertised version to exercise the comparison.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("YAWS_MODE", "patched") == "vuln"
VERSION = os.environ.get("YAWS_VERSION") or ("1.85" if VULN_MODE else "1.86")
DECOY = os.environ.get("YAWS_DECOY") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "Yaws/%s Yet Another Web Server" % VERSION if not DECOY else "Apache/2.4.58"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            # decoy: a page body naming Yaws/1.0 must never be matched
            self._send(200, "<html><body>Yaws/1.0 notes</body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
