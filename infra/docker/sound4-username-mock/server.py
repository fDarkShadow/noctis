#!/usr/bin/env python3
"""SOUND4 login.php username injection CVE-2022-50794: vuln, patched, slow (always late), other."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SOUND4U_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<title>Web UI</title>" if MODE == "other" else "<title>SOUND4 - Login</title>")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        m = re.match(r"\$\(sleep (\d)\)$", form.get("username", [""])[0])
        if MODE == "slow":
            time.sleep(7)
        elif m and MODE == "vuln":
            time.sleep(int(m.group(1)))
        self._send(200, "<p>Wrong password</p>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
