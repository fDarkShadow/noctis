#!/usr/bin/env python3
"""Welotec egOS WebGUI mock.

EGOS_MODE:
  vuln      accepts HS256 tokens signed with the key built into egOS before 1.7.7
  patched   signs with a random key, as egOS 1.7.7 does
  open      the info endpoint answers without any token
  catchall  every path answers 200 with the info JSON and the page title
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EGOS_MODE", "patched")
KEY = "4X%hEv#VMCl2$KpiPR^dB*srd!uGDMCvmowU0Zm#4qS9ie0gbL@ObQjUnC!DeS!V0ITBhR6xVXdJcMkhGOWOySPAWtXlealacY3"
if MODE != "vuln":
    KEY = secrets.token_urlsafe(64)

PAGE = '<!doctype html><html lang=""><head><title>Edge Gateway</title></head><body><div id="app"></div></body></html>'
INFO = '{"data":{"cpu_count":4,"hw":"EG500V2\\n","sw":"1.7.4\\n"}}\n'


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def check(token):
    try:
        head, body, sig = token.split(".")
        good = hmac.new(KEY.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if json.loads(b64(head)).get("alg") != "HS256" or not hmac.compare_digest(good, b64(sig)):
            return False
        claims = json.loads(b64(body))
        return isinstance(claims.get("sub"), str) and claims.get("exp", 0) > time.time()
    except Exception:
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, PAGE + INFO, "text/html")
        elif self.path == "/api/get_static_system_info":
            auth = self.headers.get("Authorization", "")
            if MODE == "open":
                self._send(200, INFO)
            elif not auth.startswith("Bearer "):
                self._send(401, '{"msg":"Missing Authorization Header"}\n')
            elif check(auth[7:]):
                self._send(200, INFO)
            else:
                self._send(422, '{"msg":"Signature verification failed"}\n')
        else:
            self._send(200, PAGE, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
