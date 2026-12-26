#!/usr/bin/env python3
"""ZKTeco ZKBio CVSecurity photoBase64 mock (CVE-2024-35431).

ZKBIO_MODE:
  vuln      - POST /app/v1/photoBase64 with a valid signature returns the file named by "path" (win.ini), base64 encoded
  patched   - the same request is refused
  honeypot  - every POST returns win.ini, whatever the path
"""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ZKBIO_MODE", "patched")
WIN_INI = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/bioLogin.do":
            self._send(200, "<html><head><title>ZKBio CVSecurity</title></head><body></body></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/app/v1/photoBase64":
            return self._send(404, "Not found", "text/plain")
        try:
            req = json.loads(raw)
            path, nonce, ts, sign = req["path"], req["nonce"], req["timestamp"], req["sign"]
        except (ValueError, KeyError):
            return self._send(400, '{"code":-1}')
        data = base64.b64encode(WIN_INI).decode()
        if MODE == "honeypot":
            return self._send(200, json.dumps({"code": 0, "data": data}))
        if sign != hashlib.md5((path + nonce[4:16] + ts).encode()).hexdigest().upper():
            return self._send(200, '{"code":-1,"msg":"sign error"}')
        if MODE == "vuln" and path.startswith("../") and path.endswith("Windows/win.ini") and "noctis-" not in path:
            return self._send(200, json.dumps({"code": 0, "data": data}))
        self._send(200, '{"code":-22,"msg":"file not found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
