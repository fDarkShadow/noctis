#!/usr/bin/env python3
"""SATO printer WebConfig mock. SATO_MODE: vuln (settings/0310 and service/6677 granted), patched (every login
refused), acceptall (every password granted -> the random-password control suppresses), emptygroups (replies carry
"groups":[] for every login -> no finding)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("SATO_MODE", "patched")
CREDS = {"settings": "0310", "service": "6677"}
GRANTED = b'{"level1":{"name":"admin"},"groups":["settings","service"],"auth":true}'
DENIED = b'{"error":"wrong password","level1":null,"auth":false,"groups":[ ]}'
EMPTY = b'{"level1":{"name":"none"},"auth":false,"groups":[]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode("latin-1")))
        if urlsplit(self.path).path != "/WebConfig/lua/auth.lua":
            return self._send(404, b"Not found")
        if MODE == "emptygroups":
            return self._send(200, EMPTY)
        ok = MODE == "acceptall" or (MODE == "vuln" and CREDS.get(form.get("group")) == form.get("pw"))
        self._send(200, GRANTED if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
