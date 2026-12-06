#!/usr/bin/env python3
"""Kolibri mock (CVE-2010-5301).

Only the Server banner matters: Kolibri answers with `Server: Kolibri-<version>`.
Vuln mode advertises 2.0 (the affected release), patched mode 2.1.
KOLIBRI_VERSION overrides the version and KOLIBRI_SERVER the whole Server value.
The overflowing HEAD request is never reproduced. A page mentioning
"Kolibri-2.0" in the body checks that only the Server header is read.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("KOLIBRI_MODE", "patched") == "vuln"
VERSION = os.environ.get("KOLIBRI_VERSION") or ("2.0" if VULN_MODE else "2.1")
SERVER = os.environ.get("KOLIBRI_SERVER") or ("Kolibri-%s" % VERSION)

PAGE = (
    "<html><head><title>Home</title></head><body>"
    "<h1>Welcome</h1><p>Old notes: this site used to run Kolibri-2.0.</p>"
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
