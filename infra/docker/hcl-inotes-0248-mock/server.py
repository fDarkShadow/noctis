#!/usr/bin/env python3
"""HCL iNotes (CVE-2025-0248). vuln: 12.0.2FP5. patched: 12.0.2FP6.
MOCK_VARIANT: v14 (14.0FP3), v145 (14.5), echo (every path returns the marker), noinotes (Domino without iNotes)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("INOTES_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        release = {"v14": "14.0FP3", "v145": "14.5"}.get(VARIANT, "12.0.2FP5" if VULN else "12.0.2FP6")
        page = "<html><!-- Domino Release %s --><body>iNotes</body></html>" % release
        if VARIANT == "echo" or (path == "/iNotes/Forms9.nsf" and VARIANT != "noinotes"):
            return self._send(200, page)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
