#!/usr/bin/env python3
"""Mock Issabel /pbxapi (CVE-2026-89026).

vuln: accepts tokens signed with the key hard-coded in index.php. package: key set by an official RPM.
patched: per-installation key.
other: an API that accepts any bearer token.
"""
import base64
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ISSABEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    KEY = {"vuln": b"da893kasdfam43k29akdkfaFFlsdfhj23rasdf",
           # value written by the %post script of issabel-framework 5.0.0-3
           "package": b"ZmYyMDJkYzVhYWZjMjI4MDliOGU0ZTZkNGU3MDVjMzQ1OWYwMTJkNWI3NjQwZjVh"}.get(MODE) or os.urandom(48)

    def _valid(self):
        token = self.headers.get("Authorization", "").partition(" ")[2]
        try:
            head, claims, sig = token.split(".")
        except ValueError:
            return False
        good = base64.urlsafe_b64encode(hmac.new(self.KEY, (head + "." + claims).encode(), hashlib.sha256).digest()).rstrip(b"=")
        return hmac.compare_digest(good, sig.encode())

    def do_GET(self):
        if not self.path.startswith("/pbxapi/manager/"):
            return self._send(404, "Not Found")
        if MODE != "other" and not self._valid():
            return self._send(403, "")
        self._send(200, '{"dbdel":["family","key"],"originate":["channel","extension","context","priority"],"reload":[]}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
