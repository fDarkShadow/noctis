#!/usr/bin/env python3
"""Buffalo LinkStation WebAxs mock. BWP_MODE: vuln (the password file is served as text/plain) | patched (403) |
echo (every path under /modules/webaxs/module/files/ answers the same user:hash text -> the control suppresses it)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("BWP_MODE", "patched")
BODY = "admin:$1$Qx7zK2mP$abcdefghijklmnopqrstuv\nguest:$1$Tt8uW3nA$zyxwvutsrqponmlkjihgfe\n"
PATH = "/modules/webaxs/module/files/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo" and p.startswith(PATH):
            return self._send(200, BODY, "text/plain")
        if p == PATH + "password":
            return self._send(200, BODY, "text/plain") if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
