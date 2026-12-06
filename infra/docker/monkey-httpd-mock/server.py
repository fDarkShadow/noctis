#!/usr/bin/env python3
"""Monkey HTTP Daemon mock (CVE-2003-0218).

Only the Server banner matters: monkeyd answers with `Server: Monkey/<version> (Linux)`.
Vuln mode advertises 0.6.1 (the last vulnerable release), patched mode 0.6.2.
MONKEY_VERSION overrides the advertised version (e.g. 0.5.0, 0.6.0, 1.0.0) and
MONKEY_SERVER the whole Server value (e.g. `Monkey/0.6.0` without the OS suffix,
a versionless `Monkey`, or another product) to exercise the version match.
The oversized POST that crashes the real daemon is never reproduced: the feed
must not send it. A page mentioning "Monkey/0.6.1" in the body checks that only
the Server header is read.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MONKEY_MODE", "patched") == "vuln"
VERSION = os.environ.get("MONKEY_VERSION") or ("0.6.1" if VULN_MODE else "0.6.2")
SERVER = os.environ.get("MONKEY_SERVER") or ("Monkey/%s (Linux)" % VERSION)

PAGE = (
    "<html><head><title>Monkey HTTP Daemon</title></head><body>"
    "<h1>It works</h1><p>Release notes: upgraded from Monkey/0.6.1 last year.</p>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self): self.do_GET()

    def do_POST(self):
        # A feed must never send the crash request: answer any POST with 500 so
        # a feed regressing to the exploit cannot pass its vuln hosts quietly.
        self._send(500, "<html><body>500 POST not expected</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
