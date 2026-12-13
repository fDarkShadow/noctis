#!/usr/bin/env python3
"""ARRIS 2307 web console mock.

ARRIS_MODE: vuln (empty-password login opens the config page) | patched (login rejected) |
blanket (honeypot: every request answers with the config page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ARRIS_MODE", "patched")
LOGIN = b'<html><head><meta name="description" content="ARRIS 2307"></head><body><form action="login.cgi"></form></body></html>'
CONFIG = b'<html><body><input name="lan_ipaddr" value="192.168.0.1"><input name="http_passwd"><input name="userNewPswd"></body></html>'
DENIED = b"<html><body>Invalid password</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, CONFIG + LOGIN)
        elif path == "/login.html":
            self._send(200, LOGIN)
        else:
            self._send(404, b"<html><body>Not Found</body></html>")

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        if MODE == "blanket":
            self._send(200, CONFIG + LOGIN)
        elif path == "/login.cgi":
            if MODE == "vuln" and body.endswith("pws="):
                self._send(200, CONFIG)
            else:
                self._send(200, DENIED)
        else:
            self._send(404, b"<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
