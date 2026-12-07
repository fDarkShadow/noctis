#!/usr/bin/env python3
"""Ziproxy mock (CVE-2010-2350).

Only the response headers matter: Ziproxy identifies itself in `Server:`/`Via:`.
Vuln mode advertises 3.1.0 (the affected release), patched mode 3.1.1.
ZIPROXY_VERSION overrides the advertised version (3.0.0, 3.10.0 ...) and
ZIPROXY_HEADER=via moves the token from Server: to Via:. The overflow itself is
never reproduced: the feed must not send it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZIPROXY_MODE", "patched") == "vuln"
VERSION = os.environ.get("ZIPROXY_VERSION") or ("3.1.0" if VULN_MODE else "3.1.1")
HEADER = os.environ.get("ZIPROXY_HEADER", "server")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "ziproxy/%s" % VERSION if HEADER == "server" else "mock"

    def do_GET(self):
        body = b"<html><body>400 Bad Request (not a proxy request)</body></html>"
        self.send_response(400)
        if HEADER == "via":
            self.send_header("Via", "1.1 ziproxy/%s" % VERSION)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
