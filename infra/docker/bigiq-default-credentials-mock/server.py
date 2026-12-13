#!/usr/bin/env python3
"""F5 BIG-IQ login mock. BIGIQ_MODE: vuln (admin/admin returns a token over JSON), patched (refused with
"Authentication failed"), acceptall (every login returns a token -> random-password control suppresses), other (not BIG-IQ: the
endpoint answers 404 and the default login must not even be tried)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("BIGIQ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        if MODE == "other":
            return self._send(404, b"Not found", "text/plain")
        if urlsplit(self.path).path != "/mgmt/shared/authn/login":
            return self._send(404, b"Not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n))
            user, pw = req["username"], req["password"]
        except Exception:
            return self._send(400, b'{"code":400,"message":"bad request"}')
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            resp = {"username": user, "loginReference": {"link": "https://localhost/mgmt/cm/system/authn/providers/local/login"},
                    "token": {"token": "ABCDEFGHIJKLMNOP", "userName": user, "timeout": 1200}}
            return self._send(200, json.dumps(resp).encode())
        self._send(401, b'{"code":401,"message":"Authentication failed."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
