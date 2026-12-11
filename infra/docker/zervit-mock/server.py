#!/usr/bin/env python3
"""Zervit web server mock (CVE-2009-1353).

Only the HTTP Server banner matters: Zervit answers with `Server: Zervit <version>`.
Vuln mode advertises 0.4, patched mode 0.5 (outside the affected range).
ZERVIT_VERSION overrides the advertised version (0.2, 0.40, 0.1 ...) to exercise
the version compare. Neither the overflow nor the traversal is reproduced.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZERVIT_MODE", "patched") == "vuln"
VERSION = os.environ.get("ZERVIT_VERSION") or ("0.4" if VULN_MODE else "0.5")

PAGE = "<html><head><title>Zervit</title></head><body><h1>It works</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "Zervit %s" % VERSION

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
