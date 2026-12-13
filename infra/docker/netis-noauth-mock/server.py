#!/usr/bin/env python3
"""Netis router web interface mock (no authentication).

NETIS_MODE: vuln (netcore.js / config.js served without a login) | patched (HTTP Basic auth required) |
blanket (honeypot: every path answers the netcore script)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NETIS_MODE", "patched")
NETCORE = "var netcore = {};\nnetcore.version = '2.0';\n"
CONFIG = 'var menu = [{name: "management", url: "/management.html"}];\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/javascript")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "patched":
            self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Netis"')])
        elif MODE == "blanket":
            self._send(200, NETCORE + CONFIG)
        elif path == "/script/netcore.js":
            self._send(200, NETCORE)
        elif path == "/config/config.js":
            self._send(200, CONFIG)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
