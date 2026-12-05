#!/usr/bin/env python3
"""TinyWeb mock (CVE-2003-1510).

Only the Server banner matters: TinyWeb answers with `Server: TinyWeb/<version>`.
Vuln mode advertises 1.9 (the release in the advisory), patched mode 1.93.
TINYWEB_VERSION overrides the advertised version (e.g. 0.9, 1.5, 1.91) and
TINYWEB_SERVER the whole Server value (e.g. another product) to exercise the
version match. The CPU-exhaustion request itself is never reproduced: the feed
must not send it. A page mentioning "TinyWeb/1.9" in the body checks that only
the Server header is read.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TINYWEB_MODE", "patched") == "vuln"
VERSION = os.environ.get("TINYWEB_VERSION") or ("1.9" if VULN_MODE else "1.93")
SERVER = os.environ.get("TINYWEB_SERVER") or ("TinyWeb/%s" % VERSION)

PAGE = (
    "<html><head><title>TinyWeb</title></head><body>"
    "<h1>Welcome</h1><p>Old notes: this site used to run TinyWeb/1.9.</p>"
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
