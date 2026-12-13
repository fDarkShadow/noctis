#!/usr/bin/env python3
"""HP IP Console Switch KVM web console mock. HPKVM_MODE: vuln (Admin with an empty password logs in), patched (Admin needs a
password; the empty one is refused), acceptall (every login is accepted -> random-password control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("HPKVM_MODE", "patched")
SID = "4815162342"
LOGIN = (b"<html><head><title>HP IP Console Switch 0x2x16 Explorer</title></head><body><form>"
         b"<input name=\"loginUsername\"><input name=\"loginPassword\"></form></body></html>")
HOME = (b"<html><body>User: Admin <a href=\"/appliance-overview.php\">Overview</a> "
        b"<a href=\"/logout.php\">Logout</a></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p == "/login.php":
            return self._send(200, LOGIN)
        if p == "/home.php":
            if "avctSessionId=" + SID in (self.headers.get("Cookie") or ""):
                return self._send(200, HOME)
            return self._send(302, b"", extra=[("Location", "/login.php")])
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/login.php":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        pw = (f.get("loginPassword") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and pw == ""):
            return self._send(302, b"", extra=[("Location", "/home.php"), ("Set-Cookie", "avctSessionId=%s; path=/" % SID)])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
