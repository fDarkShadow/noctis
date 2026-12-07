#!/usr/bin/env python3
"""Ziproxy mock (CVE-2010-1513).

Only the `Server: ziproxy/<version>` header matters. Vuln mode advertises 3.0.0,
patched mode 3.1.0. ZIPROXY_VERSION overrides the advertised version (e.g. 2.7.1,
3, 3.0.1) to exercise the version compare. A headerless `GET / ` request (the
form the NASL sends) is answered like an HTTP/1.0 one. The overflow is never
reproduced: the feed must not send it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZIPROXY_MODE", "patched") == "vuln"
VERSION = os.environ.get("ZIPROXY_VERSION") or ("3.0.0" if VULN_MODE else "3.1.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "ziproxy/%s" % VERSION

    def parse_request(self):
        line = self.raw_requestline.decode("latin-1").strip()
        if len(line.split()) == 2:
            self.raw_requestline = (line + " HTTP/1.0\r\n").encode()
        return super().parse_request()

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(400, "<html><body>Bad request</body></html>")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
