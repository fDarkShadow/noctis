#!/usr/bin/env python3
"""ThriveX-Server assistant list (CVE-2025-57266), replies as recorded on 3.1.3 and 3.1.4.

THRIVEX_MODE vuln | patched; THRIVEX_VARIANT "empty" = no assistant configured, "catchall" = another
server that returns the same list on every path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("THRIVEX_MODE", "patched") == "vuln"
VARIANT = os.environ.get("THRIVEX_VARIANT", "")
RECORD = '{"id":1,"name":"demo","key":"sk-NOCTIS-EXAMPLE-KEY","model":"deepseek-chat","isDefault":1}'
DENIED = '{"code":401,"message":"Cannot invoke \\"String.startsWith(String)\\" because \\"token\\" is null","data":null}'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<h1>Hello ThriveX</h1>", "text/plain;charset=UTF-8")
        else:
            self._send(404, "")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        listing = '{"code":200,"message":"ok","data":[%s]}' % ("" if VARIANT == "empty" else RECORD)
        if VARIANT == "catchall":
            self._send(200, listing, "application/json")
        elif self.path != "/api/assistant/list":
            self._send(404, "")
        elif VULN:
            self._send(200, listing, "application/json")
        else:
            self._send(401, DENIED, "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
