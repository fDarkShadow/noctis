#!/usr/bin/env python3
"""Vodafone H500s mock for CVE-2022-4985: /data/activation.json and the Wi-Fi password it carries.

H500S_MODE=vuln answers without a session, patched refuses. The password is a made-up value.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("H500S_MODE", "patched") == "vuln"
DATA = json.dumps([
    {"vartype": "value", "varid": "encrypt_mode", "varvalue": "none"},
    {"wifi_ssid": "Vodafone-NOCTIS", "wifi_password": "noctis-mock-passphrase"},
])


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
        if urlsplit(self.path).path != "/data/activation.json":
            return self._send(404, "Not found")
        if not VULN:
            return self._send(401, "Unauthorized")
        return self._send(200, DATA, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
