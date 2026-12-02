#!/usr/bin/env python3
"""Zeus Web Server — Server header fingerprint (CVE-2010-0359).

Zeus writes `Server: Zeus/<major>.<minor>[r<revision>]` on every reply.

  ZEUS_MODE=vuln     -> Zeus/4.3r4 (last release before the 4.3r5 fix)
  ZEUS_MODE=patched  -> Zeus/4.3r5 (first fixed release)
  ZEUS_VERSION=x.y[rN] overrides the advertised version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZEUS_MODE", "patched") == "vuln"
VERSION = os.environ.get("ZEUS_VERSION") or ("4.3r4" if VULN_MODE else "4.3r5")

INDEX = (
    "<html><head><title>Welcome</title></head><body>"
    "<h1>It works</h1><p>Default page of this Zeus virtual server.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Zeus/" + VERSION

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, INDEX)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
