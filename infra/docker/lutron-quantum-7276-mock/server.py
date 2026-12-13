#!/usr/bin/env python3
"""Lutron Quantum BACnet Integration mock — unauthenticated /DbXmlInfo.xml (CVE-2018-7276, CVE-2018-8880).

Modes (LUTRON_MODE):
  vuln      /DbXmlInfo.xml returns the project database summary (coordinates, copyright).
  patched   the file asks for a login (401).
  catchall  honeypot: every path returns the same XML.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LUTRON_MODE", "patched")

XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<Project>\n"
    "<Copyright>Copyright (c) 2002-2016 Lutron Electronics Co., Inc.</Copyright>\n"
    "<Latitude>40.7128</Latitude>\n"
    "<Longitude>-74.0060</Longitude>\n"
    "</Project>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, XML)
        elif MODE == "vuln" and path == "/DbXmlInfo.xml":
            self._send(200, XML)
        elif MODE == "patched" and path == "/DbXmlInfo.xml":
            self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
