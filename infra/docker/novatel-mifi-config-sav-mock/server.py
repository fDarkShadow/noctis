#!/usr/bin/env python3
"""Novatel MiFi 2352 config.xml.sav disclosure mock.

MIFI_MODE:
  vuln     /config.xml.sav serves the saved WiFi configuration
  patched  the file is not served (404)
  echo     honeypot: every path answers the same configuration
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MIFI_MODE", "patched")
PAGE = ('<?xml version="1.0"?><config><WiFi><ssid>MiFi2352</ssid><Secure>WPA2</Secure>'
        '<keyindex>1</keyindex></WiFi></config>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/config.xml.sav":
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
