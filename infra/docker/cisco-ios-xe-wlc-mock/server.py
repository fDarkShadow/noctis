#!/usr/bin/env python3
"""Cisco IOS XE WLC upload service mock — CVE-2025-20188.

WLC_MODE:
  vuln     the token is verified with "notfound"; a GET with a valid token answers
           "Method Not Allowed" with status 200
  vuln405  as vuln, status 405, and only the /ap_spec_rec/upload/ location exists
  patched  the token is verified with a generated key (the default)
  open     every request answers "Method Not Allowed", whatever the token (FP guard)
"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WLC_MODE", "patched")
KEY = b"notfound" if MODE.startswith("vuln") else os.urandom(32).hex().encode()
PATHS = ("/ap_spec_rec/upload/",) if MODE == "vuln405" else ("/aparchive/upload", "/ap_spec_rec/upload/")


def verified(token):
    try:
        msg, sig = token.rsplit(".", 1)
    except ValueError:
        return False
    want = base64.urlsafe_b64encode(hmac.new(KEY, msg.encode(), hashlib.sha256).digest()).rstrip(b"=")
    return hmac.compare_digest(want, sig.encode())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "open":
            return self._send(200, "Method Not Allowed\n")
        if not url.path.startswith(PATHS):
            return self._send(404, "Not found")
        if not verified(parse_qs(url.query).get("jwt", [""])[0]):
            return self._send(401, "signature mismatch\n")
        self._send(405 if MODE == "vuln405" else 200, "Method Not Allowed\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
