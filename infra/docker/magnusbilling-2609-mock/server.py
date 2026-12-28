#!/usr/bin/env python3
"""MagnusBilling (CVE-2025-2609). vuln: build of 2025-03-11. patched: build of 2025-04-08.
MOCK_VARIANT: other (another application's page with an old date), fix0321 (first fixed build, 2025-03-21)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MB_MODE", "patched") == "vuln"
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
        if urlsplit(self.path).path != "/mbilling/index.html":
            return self._send(404, "Not found")
        title = "Billing portal" if VARIANT == "other" else "MagnusBilling"
        date = "Tue, 11 Mar 2025 23:27:00 GMT" if VULN else "Tue, 08 Apr 2025 15:35:00 GMT"
        if VARIANT == "fix0321":
            date = "Fri, 21 Mar 2025 19:30:00 GMT"
        body = ("<html><head><title>\n            %s\n        </title></head><body>"
                "<script>document.getElementById('name-system')</script></body></html>" % title)
        return self._send(200, body, headers=[("Last-Modified", date)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
