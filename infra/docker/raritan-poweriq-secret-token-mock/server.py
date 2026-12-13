#!/usr/bin/env python3
"""Raritan Power IQ login page mock (Rails signed session cookie).

RARITAN_TOKEN_MODE:
  vuln     the _session_id cookie is signed with the secret token shipped with the product
  patched  the cookie is signed with a per-installation secret
  echo     honeypot: a fixed, unsigned-looking cookie with a bogus signature
"""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote

from mocklib import serve

MODE = os.environ.get("RARITAN_TOKEN_MODE", "patched")
SHIPPED = b"8e238c9702412d475a4c44b7726a0537"
LOCAL = b"0f1e2d3c4b5a69788796a5b4c3d2e1f0"
DATA = "BAh7B0kiD3Nlc3Npb25faWQGOgZFVEkiJWFiY2RlZjAxMjM0NTY3ODkwYWJjZGVmMDEyMzQ1NjcGOwBU+/="


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split("?")[0] != "/login/login":
            body = b"Not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        key = SHIPPED if MODE == "vuln" else LOCAL
        sig = hmac.new(key, unquote(quote(DATA, safe="")).encode(), hashlib.sha1).hexdigest()
        if MODE == "echo":
            sig = "0" * 40
        body = b"<html><body>Power IQ login</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "_session_id=" + quote(DATA, safe="") + "--" + sig + "; path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
