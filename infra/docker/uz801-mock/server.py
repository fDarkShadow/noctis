#!/usr/bin/env python3
"""Elinktek UZ801 dongle web panel mock (CVE-2026-105104).

UZ801_MODE: vuln (factory password accepted), patched (another password),
other (a catch-all that answers success to every login).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("UZ801_MODE", "patched")
PASSWORD = "admin" if MODE == "vuln" else "unique-per-unit-4471"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            req = json.loads(raw)
        except ValueError:
            req = {}
        ok = MODE == "other" or (req.get("username") == "admin" and req.get("password") == PASSWORD)
        if self.path != "/ajax" or req.get("funcNo") != 1000:
            self._send(404, "{}")
        elif ok:
            self._send(200, json.dumps({"results": [{"net_mode": 0, "fwversion": "UZ801-V3.4.3", "conn_mode": "1"}],
                                        "error_info": "none", "flag": "1"}, separators=(",", ":")))
        else:
            self._send(200, json.dumps({"error_info": "password error!", "flag": "0"}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
