#!/usr/bin/env python3
"""Jenkins mock for CVE-2015-8103 (version check via the X-Jenkins header).

Like a real Jenkins with security on, every URL answers 403 yet carries
X-Jenkins / X-Jenkins-CLI-Port. JENKINS8103_VERSION selects the reported version;
the Dockerfile sets the default (vuln 1.637, patched 1.638).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("JENKINS8103_VERSION", "1.638")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Jenkins", VERSION)
        self.send_header("X-Jenkins-CLI-Port", "50000")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(403, "<html><body>Authentication required</body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
