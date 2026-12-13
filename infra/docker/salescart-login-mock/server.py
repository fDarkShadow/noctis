#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# SALESCART_MODE: vuln (login SQLi), patched, echo (every login sets the cookie: must stay clean),
# nogate (login page without SalesCart markers)
MODE = os.environ.get("SALESCART_MODE", "patched")
BASE = os.environ.get("SALESCART_DIR", "")

LOGIN = b"<html><title>Customer Control Panel</title><form action=cmenu.asp method=post></form></html>"
COOKIE = "SalesCart=rememberme=ON&password=secret&email=admin%40example.com; path=/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == BASE + "/online/customer/customer_login.asp":
            self._send(200, b"<html>plain</html>" if MODE == "nogate" else LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin1"))
        if self.path != BASE + "/online/customer/cmenu.asp":
            return self._send(404, "Not found")
        inj = "'" in (f.get("name") or [""])[0] and "or" in (f.get("name") or [""])[0].lower()
        if MODE == "echo" or (MODE == "vuln" and inj):
            self._send(200, "<html>Welcome</html>", [("Set-Cookie", COOKIE)])
        else:
            self._send(200, "<html>Login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
