#!/usr/bin/env python3
"""AlienVault OSSIM / USM < 5.3.6 mock — /av/api/1.0/system/local/network/fqdn command injection.

POST /av/api/1.0/system/local/network/fqdn  host_ip=<ip>;expr <a> + <b>

OSSIM_FQDN_MODE
  vuln     the injected "expr a + b" runs and its output is part of the JSON error message
  patched  host_ip is validated: 400, no command runs
  blanket  honeypot: answers a fixed number for any request
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("OSSIM_FQDN_MODE", "patched")
EXPR = re.compile(r"^[^;]*;\s*expr\s+(\d+)\s*\+\s*(\d+)\s*$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/av/api/1.0/system/local/network/fqdn":
            return self._send(404, {"status": "error", "message": "not found"})
        n = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        host_ip = form.get("host_ip", [""])[0]
        if MODE == "blanket":
            return self._send(500, {"status": "error", "message": "command failed: 1234567"})
        m = EXPR.match(host_ip)
        if MODE == "vuln" and m:
            out = str(int(m.group(1)) + int(m.group(2)))
            return self._send(500, {"status": "error", "message": "Cannot set the FQDN: " + out})
        return self._send(400, {"status": "error", "message": "Bad host_ip"})

    def do_GET(self):
        self._send(404, {"status": "error", "message": "not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
