#!/usr/bin/env python3
"""Cisco DPC2420 filename.gwc configuration disclosure mock.

DPC2420_MODE:
  vuln     /webstar.html is the Cable Modem interface and /filename.gwc serves the configuration without login
  patched  /filename.gwc is not served (404)
  echo     honeypot: every path answers the interface page followed by the configuration fields
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DPC2420_MODE", "patched")
FRONT = "<HTML><HEAD><TITLE>Cisco Cable Modem</TITLE></HEAD><BODY>DPC2420</BODY></HTML>"
CFG = "Model Number: DPC2420\nSerial Number: 123456789\nUser Password: NOCTIS-REDACTED\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, FRONT + CFG)
        if path == "/webstar.html":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/filename.gwc":
            return self._send(200, CFG)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
