#!/usr/bin/env python3
"""ServerZilla reset.php. Modes: vuln, patched (escaped email), accept_all (any code accepted), other."""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("SERVERZILLA_MODE", "patched")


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

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == "/reset.php":
            self._send(200, '<title>ServerZilla</title><div class="panel-title">ServerZilla: Reset</div>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "other" or urlsplit(self.path).path != "/reset.php" or "newpass" in form:
            self._send(404, "Not found")
            return
        m = re.fullmatch(r"noctis\w+' UNION SELECT (\d+)\*(\d+)-- -", form.get("email", ""))
        ok = MODE == "accept_all" or (MODE == "vuln" and m and form.get("code") == str(int(m[1]) * int(m[2])))
        if ok:
            self._send(200, '<div class="panel-title">ServerZilla: New Password</div>')
        elif MODE == "vuln" and m:
            self._send(200, '<script>bootbox.alert("The code you inserted is wrong. Try again from beginning.")</script>')
        else:
            self._send(200, "<title>ServerZilla</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
