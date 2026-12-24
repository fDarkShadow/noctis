#!/usr/bin/env python3
"""WISE-DeviceOn account API. DEVICEON_MODE: vuln (fixed published key), patched (random key), echo (returns the account whatever the token), other (catch-all page)."""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DEVICEON_MODE", "patched")
KEY = b"JWT@EI-RMM@WISE-PaaS" if MODE == "vuln" else os.urandom(32)
ACCOUNT = {"aid": 1, "name": "root", "email": "root@advantech.com.tw", "role": "root"}


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def valid(cookie):
    token = cookie.split("EIRMMToken=", 1)[-1].split(";")[0]
    try:
        head, claims, sig = token.split(".")
        good = b64(hmac.new(KEY, (head + "." + claims).encode(), hashlib.sha512).digest())
        email = json.loads(base64.urlsafe_b64decode(claims + "==")).get("email")
    except ValueError:
        return False
    return hmac.compare_digest(good, sig) and email == ACCOUNT["email"]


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
        if MODE == "other":
            self._send(200, "<html><body>root@advantech.com.tw</body></html>")
        elif self.path != "/rmm/v1/accounts/myself":
            self._send(404, "Not found")
        elif MODE == "echo" or valid(self.headers.get("Cookie", "")):
            self._send(200, json.dumps(ACCOUNT), "application/json")
        else:
            self._send(401, '{"ErrorCode":"1001","Description":"Unauthorized"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
