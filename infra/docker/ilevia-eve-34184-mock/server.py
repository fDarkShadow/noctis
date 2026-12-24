#!/usr/bin/env python3
"""Ilevia EVE X1 login mock (CVE-2025-34184). Modes: vuln (output returned), blind (delay only),
patched (password quoted for the shell), echo (reflects the request body), slow (every reply late).
The shell is simulated: only `sleep N` and `echo NOCTIS$((a*b))` are interpreted."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EVE34184_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/ajax/php/login.php":
            self._send(404, "Not found")
            return
        if MODE == "echo":
            self._send(200, raw + "\n" + str(parse_qs(raw)))
            return
        if MODE == "slow":
            time.sleep(7)
        passwd = parse_qs(raw).get("passwd", [""])[0]
        out = ""
        if MODE in ("vuln", "blind"):
            delay = re.search(r"sleep (\d+)", passwd)
            if delay:
                time.sleep(min(int(delay.group(1)), 10))
            product = re.fullmatch(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\);#", passwd)
            if product and MODE == "vuln":
                out = "NOCTIS%d\n" % (int(product.group(1)) * int(product.group(2)))
        self._send(200, out + '{"err":1,"msg":"Login failed"}', "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
