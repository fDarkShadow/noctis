#!/usr/bin/env python3
"""Simple Admin Core mock. vuln: public secret, API at /; vuln_proxy: API under /sys-api; patched: own secret;
noverify: any bearer token accepted (not this flaw); noauth: the list is public (not this flaw)."""
import base64
import hashlib
import hmac
import json
import time


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIMPLE_ADMIN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = "/sys-api/role/list" if MODE == "vuln_proxy" else "/role/list"
        if self.path != path:
            return self._send(404, "404 page not found", "text/plain")
        ok = '{"code":0,"msg":"ok","data":{"total":2,"data":[{"id":1,"name":"role.admin","code":"001"}]}}'
        token = (self.headers.get("Authorization") or "")[7:]
        if MODE == "noauth" or (MODE == "noverify" and token):
            return self._send(200, ok)
        secret = b"jS6VKDtsJf3z1n2VKDtsJf3z1n2" if MODE.startswith("vuln") else b"a-private-secret-set-by-the-operator"
        parts = token.split(".")
        if len(parts) == 3:
            sig = b64(hmac.new(secret, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
            if hmac.compare_digest(sig, parts[2]):
                claims = json.loads(unb64(parts[1]))
                if claims.get("roleId") == "001" and claims.get("exp", 0) > time.time():
                    return self._send(200, ok)
        self._send(401, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
