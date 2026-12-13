#!/usr/bin/env python3
"""Telesquare SDT-CS3B1 systemutil.cgi information disclosure mock.

SDTCS3_MODE:
  vuln     systemutil.cgi?Command=SystemInfo returns the system information XML
  patched  systemutil.cgi requires a login (401)
  echo     honeypot: every request returns the system information XML
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SDTCS3_MODE", "patched")
XML = ("<?xml version=\"1.0\"?><SystemInfo><Model>SDT-CS3B1</Model><FwVer>SDT-CS3B1_V1.0</FwVer>"
       "<LteVer>LTE_1.0</LteVer><CMState>Connected</CMState><uicc_state>Ready</uicc_state></SystemInfo>")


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
        u = urlsplit(self.path)
        cmd = parse_qs(u.query).get("Command", [""])[0]
        if MODE == "echo":
            return self._send(200, XML)
        if u.path != "/cgi-bin/systemutil.cgi":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, XML) if cmd == "SystemInfo" else self._send(200, "<Error/>")
        self._send(401, "Authorization required")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
