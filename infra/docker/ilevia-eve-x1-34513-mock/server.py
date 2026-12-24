#!/usr/bin/env python3
"""Ilevia EVE X1 mbus_build_from_csv.php. EVE_MODE: vuln (sleep in mbus_file runs), patched (never runs it), slow (every POST takes 9 s), other (not EVE, but sleeps)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("EVE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login/login.php" and MODE != "other":
            self._send(200, "<html><head><title>EVE Manager</title></head><body>Ilevia</body></html>")
        elif MODE == "other":
            self._send(200, "<html><body>Welcome</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/ajax/php/mbus_build_from_csv.php":
            return self._send(404, "Not found")
        value = parse_qs(body).get("mbus_file", [""])[0]
        found = re.search(r"`sleep (\d+)`", value)
        if MODE == "slow":
            time.sleep(9)
        elif MODE in ("vuln", "other") and found:
            time.sleep(min(int(found.group(1)), 10))
        self._send(200, '{"err":0,"msg":""}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
