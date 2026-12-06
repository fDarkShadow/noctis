#!/usr/bin/env python3
"""Apache 1.3 + mod_ssl banner mock (CVE-2004-0700).

Only the HTTP Server banner matters. Vuln mode advertises
`Apache/1.3.29 (Unix) mod_ssl/2.8.16 OpenSSL/0.9.7c` (mod_ssl older than 2.8.19),
patched mode `Apache/1.3.31 (Unix) mod_ssl/2.8.19 OpenSSL/0.9.7d` (first fixed
release). MODSSL_SERVER overrides the whole Server value to exercise the version
compare, the Apache 1.x gate and the Darwin exclusion. Every page body carries a
decoy `mod_ssl/2.8.16` string so TN hosts prove the match is scoped to the
Server header. The format string itself is never reproduced.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MODSSL_MODE", "patched") == "vuln"
SERVER = os.environ.get("MODSSL_SERVER") or (
    "Apache/1.3.29 (Unix) mod_ssl/2.8.16 OpenSSL/0.9.7c" if VULN_MODE
    else "Apache/1.3.31 (Unix) mod_ssl/2.8.19 OpenSSL/0.9.7d"
)

PAGE = (
    "<html><head><title>Test Page for Apache Installation</title></head><body>"
    "<h1>It Worked!</h1><p>Powered by Apache/1.3.29 with mod_ssl/2.8.16.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Decoy", "Server: Apache/1.3.29 mod_ssl/2.8.16")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
