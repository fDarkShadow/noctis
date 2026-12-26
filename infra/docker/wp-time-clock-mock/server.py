#!/usr/bin/env python3
"""Time Clock for WordPress (CVE-2024-9593): the anonymous AJAX action etimeclockwp_load_function.

TIMECLOCK_MODE: vuln (runs pi), patched (action removed: WordPress answers 400 "0"), catchall
(prints the digits of pi for every request, to prove the control request keeps it unreported).
TIMECLOCK_PREFIX: WordPress installed in a sub-directory.
TIMECLOCK_NOISE: stray output (BOM, blank line) printed before every answer, as broken PHP files do.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("TIMECLOCK_MODE", "patched")
PREFIX = os.environ.get("TIMECLOCK_PREFIX", "")
NOISE = os.environ.get("TIMECLOCK_NOISE", "")
PI = "3.1415926535898"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = (("\ufeff\n" if NOISE else "") + body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200 if MODE == "catchall" else 404, PI if MODE == "catchall" else "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "catchall":
            return self._send(200, PI)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE != "vuln" or form.get("action") != ["etimeclockwp_load_function"]:
            return self._send(400, "0")
        # call_user_func of an existing function; only pi() is emulated
        self._send(200, PI if form.get("function") == ["pi"] else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
