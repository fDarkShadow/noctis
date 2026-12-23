#!/usr/bin/env python3
"""Jpom menu route behind the JPOM-USER-TOKEN login (2.11.12 vulnerable, 2.11.13 fixed).

JPOM_MODE is vuln / patched / other (a catch-all site answering every request alike).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JPOM_MODE", "patched")
MENU = '{"code":200,"msg":"","data":[{"title":"overview","icon_v3":"laptop","id":"overview"}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if MODE == "other":
            return self._send(200, MENU)
        if self.path != "/menus_data.json":
            return self._send(404, '{"code":500,"msg":"not found"}')
        if MODE == "vuln" and self.headers.get("JPOM-USER-TOKEN") == "is not null":
            return self._send(200, MENU)
        return self._send(200, '{"code":800,"msg":"login expired"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
