#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("BOTSHARP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PUBLISHED = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJuYW1laWQiOiJub2N0aXMtcHJvYmUiLCJ1bmlxdWVfbmFtZSI6Im5vY3Rpcy1wcm9iZSIsImlzcyI6ImJvdHNoYXJwIiwiYXVkIjoiYm90c2hhcnAiLCJuYmYiOjE3MDAwMDAwMDAsImV4cCI6NDEwMjQ0NDgwMH0.D15tAKa1wZh37EUOdESRfviDWkYTkfxIWoHDcYbm3Ds"
SETTINGS = '{"dataDir":"agents","templateFormat":"liquid","hostAgentId":"01e2fc5c-2c89-4ec7-8470-7688608b496c"}'



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def route(self):
        if self.path != "/agent/settings":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization", "")
        # "open": authentication disabled; "anytoken": signatures not checked
        if VARIANT == "open" or (VARIANT == "anytoken" and auth) or (VULN and auth == PUBLISHED):
            return self._send(200, SETTINGS, "application/json")
        self._send(401, "", headers={"WWW-Authenticate": "Bearer"})

    def do_GET(self): self.route()

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
