#!/usr/bin/env python3
# Mock for the SoftPerfect Bandwidth Manager 2.9.10 XML management interface (authentication bypass).
#
# SPBM_MODE
#   vuln     : POST / without Authorization -> "Authorization header required"; with an undecodable
#              "Basic AAAA" the getoptions command is answered with <status>OK</status> and an options dump.
#   patched  : an Authorization header that does not decode to valid credentials is refused (401).
#   open     : no authentication at all (answers the options to every POST, even without credentials).
#   blanket  : answers <status>OK</status> with a password to every POST, but never asks for credentials.
from http.server import BaseHTTPRequestHandler, HTTPServer
import os

from mocklib import serve

MODE = os.environ.get("SPBM_MODE", "patched")
OPTIONS = (
    '<?xml version="1.0" encoding="windows-1252"?>\n<response><status>OK</status>'
    "<options><adminuser>admin</adminuser><password>s3cret-not-reported</password></options></response>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        auth = self.headers.get("Authorization")
        if MODE in ("open", "blanket"):
            self._send(200, OPTIONS)
            return
        if not auth:
            # replies before the (possibly short) body is read, as the real service does
            self._send(401, "<response><status>Error</status><message>Authorization header required</message></response>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        if MODE == "vuln" and auth.strip() == "Basic AAAA" and "<command>getoptions</command>" in body:
            self._send(200, OPTIONS)
            return
        self._send(401, "<response><status>Error</status><message>Invalid credentials</message></response>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
