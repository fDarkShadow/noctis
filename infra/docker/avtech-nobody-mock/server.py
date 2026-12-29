#!/usr/bin/env python3
"""AVTECH streamd authentication bypass with /nobody (CVE-2025-34065).

Modes: vuln (any URL holding "/nobody" needs no login), patched (login required), catchall (every
URL returns the firmware properties)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVTECH_NOBODY_MODE", "patched")

PROPS = "0\nOK\nProperties.Firmware.Version=1017-1003-1009-1003\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            return self._send(200, PROPS, "text/plain")
        if path != "/cgi-bin/user/Config.cgi":
            return self._send(404, "Not Found", "text/plain")
        if MODE == "vuln" and "/nobody" in self.path and "category=Properties.Firmware.*" in query:
            return self._send(200, PROPS, "text/plain")
        self._send(401, "Unauthorized", "text/plain", [("WWW-Authenticate", 'Basic realm="DVR"')])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
