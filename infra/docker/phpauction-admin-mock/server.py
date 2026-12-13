#!/usr/bin/env python3
"""phpauction admin.php mock. PHPAUCTION_MODE: vuln (cookie authenticated=1 opens the menu), patched (login page),
open (menu without a cookie -> baseline suppresses), badcookie (menu only for authenticated=1 but with no markers).
PHPAUCTION_DIR: directory of the app (default "", e.g. /auction)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPAUCTION_MODE", "patched")
APPDIR = os.environ.get("PHPAUCTION_DIR", "")
MENU = (b"<html><head><title>Administration</title></head><body><a href='settings.php'>Settings</a> "
        b"<a href='durations.php'>Durations</a> <a href='main.php'>Main</a></body></html>")
LOGIN = b"<html><body><form method=post action=login.php>Username <input name=username> Password <input name=password></form></body></html>"
PLAIN = b"<html><body>Welcome back</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != APPDIR + "/admin/admin.php":
            return self._send(404, b"Not found")
        authed = "authenticated=1" in self.headers.get("Cookie", "")
        if MODE == "open" or (MODE == "vuln" and authed):
            return self._send(200, MENU)
        if MODE == "badcookie" and authed:
            return self._send(200, PLAIN)
        self._send(200, LOGIN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
