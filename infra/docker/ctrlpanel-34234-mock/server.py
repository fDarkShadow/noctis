#!/usr/bin/env python3
"""CtrlPanel installer mock (CVE-2026-34234).

CTRLPANEL_MODE: vuln (form handlers run before the install.lock check, <= 1.1.1), patched (lock checked first, 1.2.0),
uninstalled (no install.lock: setup wizard), redirect_all (every POST is redirected: not a handler proof).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CTRLPANEL_MODE", "patched")
LOCKED = "The installation has been completed already. Please delete the File 'install.lock' to re-run"
PATH = "/installer/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"))

    def _redirect(self):
        self._send(302, "", headers={"Location": "index.php"})

    def do_GET(self):
        if urlsplit(self.path).path != PATH:
            return self._send(404, "Not found")
        if MODE == "uninstalled":
            return self._send(200, "<h1>CtrlPanel Installation</h1>")
        self._send(200, LOCKED)

    def do_POST(self):
        form = self._form()
        if urlsplit(self.path).path != PATH:
            return self._send(404, "Not found")
        if MODE == "redirect_all" or (MODE in ("vuln", "uninstalled") and "checkGeneral" in form):
            return self._redirect()
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
