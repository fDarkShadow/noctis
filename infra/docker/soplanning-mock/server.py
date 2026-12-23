#!/usr/bin/env python3
"""SOPlanning login page (CVE-2026-40543). Modes (SOPLANNING_MODE): vuln (1.55.00), patched (1.56.00),
custom (1.55.00 with a custom
application title), other (unrelated login page showing the same version)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SOPLANNING_MODE", "patched")
VERSION = "1.56.00" if MODE == "patched" else "1.55.00"
TITLE = "Team Planner" if MODE in ("other", "custom") else "SOPlanning - Simple Online Planning"
MARKER = "brand" if MODE == "other" else ("soplanning_index_title1" if MODE == "custom" else "soplanning_index_title2")
PAGE = f"""<!DOCTYPE html>
<html><head><title>{TITLE}</title></head><body>
<h3 class="text-center">
    <span class="{MARKER}">{TITLE}</span>
    <small>v{VERSION}</small>
</h3>
<form action="process/login" method="post" class="form-horizontal box" id="formLogin">
<input type="text" class="form-control" name="login" id="login" />
</form>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == "/":
            self._send(302, "", [("Location", "/www/")])
        elif path == "/www/":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
