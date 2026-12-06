#!/usr/bin/env python3
"""PHP version banner mock (PHP <= 4.2.2 mail() injection, CVE-2002-0985/0986).

Only the HTTP response headers matter. Vuln mode looks like Apache 1.3 + mod_php
4.2.2 (`Server: Apache/1.3.26 (Unix) PHP/4.2.2`, `X-Powered-By: PHP/4.2.2`),
patched mode like the first fixed release 4.2.3. PHP_SERVER and PHP_POWERED_BY
override each header value ("-" drops the header) to exercise the version compare
and the header scoping. Every reply carries decoy `PHP/4.1.2` strings in the body
and in an unrelated header, so TN hosts prove the match is scoped to the Server and
X-Powered-By lines. mail() itself is never reproduced.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PHP_MODE", "patched") == "vuln"
VERSION = "4.2.2" if VULN_MODE else "4.2.3"
SERVER = os.environ.get("PHP_SERVER") or f"Apache/1.3.26 (Unix) PHP/{VERSION}"
POWERED_BY = os.environ.get("PHP_POWERED_BY") or f"PHP/{VERSION}"

PAGE = (
    "<html><head><title>Welcome</title></head><body>"
    "<h1>It works</h1><p>Upgraded from PHP/4.1.2 last year.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        # "-" drops the Server header entirely (send_response always adds one).
        return SERVER

    def send_header(self, keyword, value):
        if keyword.lower() == "server" and value == "-":
            return
        super().send_header(keyword, value)

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if POWERED_BY != "-":
            self.send_header("X-Powered-By", POWERED_BY)
        self.send_header("X-Decoy", "X-Powered-By: PHP/4.1.2")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.php"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
