#!/usr/bin/env python3
"""phpMyFAQ second-factor step (CVE-2026-56737)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("PMF_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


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

    HOME = ('<html><head><meta content="phpMyFAQ %s" name="application-name"></head>'
            '<body><form method="post"><input type="password" name="faqpassword"></form></body></html>')

    def do_GET(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        if self.path == "/index.php" and VARIANT == "tokenhome":
            # a home page that already carries a token input proves nothing
            self._send(200, self.HOME % "4.1.6" + '<input type="text" name="token">')
        elif self.path == "/index.php":
            self._send(200, self.HOME % ("4.1.5" if VULN else "4.1.6"))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/index.php":
            self._send(404, "Not found")
        elif (VULN or VARIANT == "tokenhome") and "user-id" in data and "token" in data:
            self._send(200, '<form method="post"><input type="hidden" name="userid" value="0">'
                            '<input type="text" class="form-control" name="token"></form>')
        else:
            self._send(200, self.HOME % ("4.1.5" if VULN else "4.1.6"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
