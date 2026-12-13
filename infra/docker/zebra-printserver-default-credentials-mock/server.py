#!/usr/bin/env python3
"""Zebra PrintServer web mock. ZEBRA_MODE: vuln (PIN 1234 grants admin), patched (every password refused),
acceptall (every password accepted -> random-password control suppresses), nobrand (accepts 1234 but /settings has
no Zebra marker -> the gate suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("ZEBRA_MODE", "patched")
SETTINGS = b"<html><head><title>Zebra Technologies</title></head><body>Internal Wired PrintServer. ENTER PASSWORD</body></html>"
GENERIC = b"<html><body>Settings</body></html>"
GRANTED = b"<html><body>Access Granted. This IP Address now has admin access to the restricted printer pages.</body></html>"
DENIED = b"<html><body>Access Denied.</body></html>"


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
        if urlsplit(self.path).path == "/settings":
            return self._send(200, GENERIC if MODE == "nobrand" else SETTINGS)
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode("latin-1")))
        if urlsplit(self.path).path != "/authorize":
            return self._send(404, b"Not found")
        ok = MODE == "acceptall" or (MODE in ("vuln", "nobrand") and form.get("0") == "1234")
        self._send(200, GRANTED if ok else DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
