#!/usr/bin/env python3
"""Smart PHP Poll admin login mock.

SPP_BYPASS_MODE:
  vuln     the login query is injectable: an always-true admin_id/admin_pass opens the menu
  patched  the login needs real credentials; the injected value is refused
  echo     honeypot: admin.php shows the menu to everyone (the baseline request must discard it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SPP_BYPASS_MODE", "patched")
LOGIN = "<html><body><h1>Smart PHP Poll v1.0 - Administration Panel</h1><form method=\"post\"><input name=\"admin_id\"><input name=\"admin_pass\"></form></body></html>"
MENU = "<html><body><h1>Smart PHP Poll v1.0</h1><td>Main Menu</td><a href=\"?l\">Logout</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/admin.php":
            return self._send(200, (LOGIN + MENU) if MODE == "echo" else LOGIN)
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path.split("?")[0] == "/admin.php":
            if MODE == "echo" or (MODE == "vuln" and "'or'" in form.get("admin_id", [""])[0]):
                return self._send(200, MENU)
            return self._send(200, LOGIN)
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
