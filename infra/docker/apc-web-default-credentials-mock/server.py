#!/usr/bin/env python3
"""APC network management card web mock. APC_MODE: vuln (apc/apc, device/apc and readonly/apc open a session),
patched (every login refused), acceptall (every login opens a session -> random-login control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("APC_MODE", "patched")
TOKEN = "APCtok0123456789"
PATH = "/NMC/Zm9vYmFy+/"
DEFAULTS = {("apc", "apc"), ("device", "apc"), ("readonly", "apc")}
LOGIN = b"<html><form action='/Forms/login1'>Log On</form></html>"
HOME = b'<html><body><a href="logout.htm">Log Off</a> UPS status</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == PATH + "home.htm":
            if TOKEN in (self.headers.get("Cookie") or ""):
                return self._send(200, HOME)
            return self._send(200, LOGIN)
        if p == PATH + "logout.htm":
            return self._send(200, b"<html>Logged off</html>")
        self._send(200, LOGIN)

    def do_POST(self):
        if urlsplit(self.path).path != "/Forms/login1":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        cred = ((f.get("login_username") or [""])[0], (f.get("login_password") or [""])[0])
        if MODE == "acceptall" or (MODE == "vuln" and cred in DEFAULTS):
            return self._send(303, b"", [("Location", PATH), ("Set-Cookie", "APC1234=%s; path=/" % TOKEN)])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
