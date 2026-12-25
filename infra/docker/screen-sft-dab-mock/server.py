#!/usr/bin/env python3
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("SFTDAB_MODE", "patched")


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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"))

    def do_GET(self):
        users = ('{"ssbtType":"userManager","ssbtIdx":0,"ssbtObj":{"admin":false,'
                 '"users":[{"user":"mockop","type":"OPERATOR","connected":false,"info":null}]}}')
        if MODE == "catchall":
            self._send(200, users, "application/json")
        elif self.path == "/system/api/userManager.cgx" and MODE == "vuln":
            self._send(200, users, "application/json")
        elif self.path == "/system/api/userManager.cgx":
            self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        os._exit(1)  # a test must never post to this API


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
