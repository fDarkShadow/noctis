#!/usr/bin/env python3
"""FastChat 0.2.36 controller. Modes: vuln, patched (registration needs a key), other."""
import base64
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FASTCHAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        if self.path == "/test_connection":
            self._send(200, '"success"')
        else:
            self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        data = self._json()
        if self.path == "/list_models":
            self._send(200, '{"data":[]}' if MODE == "other" else '{"models":[]}')
        elif self.path != "/register_worker":
            self._send(404, '{"detail":"Not Found"}')
        elif MODE != "vuln":
            self._send(401, '{"detail":"Unauthorized"}')
        else:
            # Like the real controller: fetch the worker status, register only a valid model list.
            url = str(data.get("worker_name", "")) + "/worker_get_status"
            try:
                with urllib.request.urlopen(urllib.request.Request(url, data=b""), timeout=5) as r:
                    reply = r.read()
            except OSError:
                self._send(200, "null")
                return
            try:
                json.loads(reply)
            except ValueError:
                self._send(500, "Internal Server Error", "text/plain")
                return
            self._send(200, "null")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
