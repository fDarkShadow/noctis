#!/usr/bin/env python3
"""D-Link DSL-320B mock — /config.bin configuration backup without authentication.

DSL320B_MODE:
  vuln     /config.bin returns the XML configuration with the credential elements
  patched  /config.bin answers 404
  always   every .bin path returns the credential elements (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DSL320B_MODE", "patched")
CFG = '<?xml version="1.0"?><InternetGatewayDevice><sysUserName value="admin"/><sysPassword value="s3cretpw"/></InternetGatewayDevice>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "always" and path.endswith(".bin"):
            self._send(200, CFG, "application/octet-stream")
        elif MODE == "vuln" and path == "/config.bin":
            self._send(200, CFG, "application/octet-stream")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
