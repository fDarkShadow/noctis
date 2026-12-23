#!/usr/bin/env python3
"""WeGIA login page and html/login.php, modelled on releases 3.6.4 and 3.6.5."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WEGIA_MODE", "patched")
PREFIX = os.environ.get("WEGIA_PREFIX", "")
DISPLAY_ERRORS = os.environ.get("WEGIA_DISPLAY_ERRORS") == "1"
WARNINGS = ("<b>Warning</b>:  Trying to access array offset on false in <b>/var/www/html/html/login.php</b><br />\n"
            "<b>Warning</b>:  Cannot modify header information - headers already sent<br />\n")

PAGE = """<!DOCTYPE html><html><head><title>Instituto</title></head><body>
<div class="lar">WeGIA</div>
<form action="./html/login.php" method="POST" enctype="multipart/form-data" class="login">
<input name="cpf"><input name="pwd" type="password"></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        data = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "other" and self.path == PREFIX + "/index.php":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "redirect_all":
            self._send(302, headers={"Location": "../html/home.php"})
        elif MODE == "other" or self.path != PREFIX + "/html/login.php":
            self._send(404, "Not found")
        elif MODE == "vuln" and form.get("c") == ["true"] and DISPLAY_ERRORS:
            self._send(200, WARNINGS)
        elif MODE == "vuln" and form.get("c") == ["true"]:
            self._send(302, headers={"Location": "../html/home.php"})
        else:
            self._send(302, headers={"Location": "../index.php?erro=erro"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
