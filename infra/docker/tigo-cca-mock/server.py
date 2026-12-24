#!/usr/bin/env python3
"""Tigo CCA mock (CVE-2025-7768). Modes: vuln, patched (built-in account refused), catchall (answers anyone)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TIGO_MODE", "patched")
BUILTIN = "Basic " + base64.b64encode(b"Tigo:$olar").decode()
INFO = '{"serial":"04C05B000000","software":"3.9.0","sysid":"12345","status":[{"name":"Kernel","status":1}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="CCA"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, INFO, "application/json")
        elif self.path != "/cgi-bin/mobile_api?cmd=DEVICE_INFO":
            self._send(404, "Not found")
        elif MODE == "vuln" and self.headers.get("Authorization") == BUILTIN:
            self._send(200, INFO, "application/json")
        else:
            self._send(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
