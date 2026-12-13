#!/usr/bin/env python3
"""Sonos /status/topology disclosure mock.

SONOS_MODE:
  vuln     GET /status/topology returns the ZPSupportInfo document, other paths 404
  patched  /status/topology requires authentication (401)
  echo     honeypot: every path returns the ZPSupportInfo document
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SONOS_MODE", "patched")
XML = (
    '<ZPSupportInfo><ZonePlayers><ZonePlayer group="RINCON_000E58A1B2C301400:1" '
    'coordinator="true" uuid="RINCON_000E58A1B2C301400">Living Room</ZonePlayer>'
    "</ZonePlayers></ZPSupportInfo>"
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
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, XML)
        if path == "/status/topology":
            if MODE == "vuln":
                return self._send(200, XML)
            return self._send(401, "Unauthorized", "text/plain")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
