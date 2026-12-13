#!/usr/bin/env python3
"""OpenStage SIP phone admin mock. OSTAGE_MODE: vuln (only the third login layout accepts 123456), patched (every
login refused), acceptall (every login accepted -> random-password control suppresses), nobrand (accepts 123456 but
the admin page has no OpenStage marker -> the gate suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("OSTAGE_MODE", "patched")
ADMIN = b"<html><head><title>Openstage IP Phone Admin</title></head><body>Admin login</body></html>"
GENERIC = b"<html><head><title>Phone</title></head><body>Login</body></html>"
CONFIG = b"<html><body><h1>IP configuration</h1>Subnet mask Default route Primary DNS</body></html>"
DENIED = b"<html><body>Wrong password</body></html>"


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
        if urlsplit(self.path).path == "/index.cmd":
            return self._send(200, GENERIC if MODE == "nobrand" else ADMIN)
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode("latin-1")))
        if urlsplit(self.path).path != "/page.cmd":
            return self._send(404, b"Not found")
        ok = False
        if MODE == "acceptall":
            ok = True
        elif MODE in ("vuln", "nobrand"):
            ok = form.get("page_submit") == "WEBMp_AdminLogin" and form.get("AdminPassword") == "123456"
        self._send(200, CONFIG if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
