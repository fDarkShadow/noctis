#!/usr/bin/env python3
"""P1 WiMAX modem mock — /login.php form posted to /ajax.cgi?action=login.

P1W_MODE:
  vuln     admin/admin123 accepted (redirect script to index.php?sid=...), any other login gets "Login Fail:"
  patched  default password changed (every login the scanner sends is refused)
  always   every login POST returns the redirect script (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("P1W_MODE", "patched")
LOGINPAGE = '<html><body><form><input name="UI_ADMIN_USERNAME"><input name="UI_ADMIN_PASSWORD"></form></body></html>'
OK = "<script>location.href='index.php?sid=3f9a1c2d';</script>"
FAIL = "<script>alert('Login Fail: wrong password');</script>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "lighttpd/1.4.28")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login.php":
            return self._send(200, LOGINPAGE)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = parse_qs(self.rfile.read(n).decode())
        if self.path != "/ajax.cgi?action=login":
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, OK)
        good = q.get("UI_ADMIN_USERNAME") == ["admin"] and q.get("UI_ADMIN_PASSWORD") == ["admin123"]
        self._send(200, OK if (MODE == "vuln" and good) else FAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
