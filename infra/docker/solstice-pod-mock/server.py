#!/usr/bin/env python3
"""Mersive Solstice Pod /api/config (CVE-2025-66573), key names from the vendor's Configuration API documentation.

SOLSTICE_MODE: vuln (anonymous configuration) or patched (401). SOLSTICE_VARIANT=other: another product's /api/config.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("SOLSTICE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SOLSTICE_VARIANT", "")
CONFIG = ('{"m_displayId":"noctis-mock","m_serverVersion":"5.5","m_productName":"Solstice",'
          '"m_displayInformation":{"m_displayName":"Meeting room"},'
          '"m_authenticationCuration":{"authenticationMode":1,"sessionKey":"4821"}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "other":
            self._send(200, '{"serverVersion":"5.5","productName":"Solstice","sessionKey":"4821"}')
        elif self.path != "/api/config":
            self._send(404, "Not found", "text/plain")
        elif VULN:
            self._send(200, CONFIG)
        else:
            self._send(401, "Unauthorized", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
