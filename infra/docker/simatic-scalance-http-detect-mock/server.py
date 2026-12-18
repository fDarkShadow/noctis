#!/usr/bin/env python3
"""Siemens SIMATIC SCALANCE web interface mock (no CVE).

GET /  and  GET /main.mwp?op=2

SCALANCE_MODE
  vuln     root page titled "Logon to SCALANCE ..."
  digest   root answers 401 with a Digest realm "SCALANCE ..." (so does every other path in digestall)
  digestall every path answers 401 with the realm (a Digest-protected device: still reported)
  combo    root page says "The WEB Management requires ..." and /main.mwp?op=2 carries deviceType="SCALANCE ..."
  patched  nothing served (404)
  echo     every path returns the logon page (control must suppress it)
  partial  200 generic page on / (FP guard)
  devonly  /main.mwp?op=2 carries deviceType but the root page lacks the combo text (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SCALANCE_MODE", "patched")
LOGON = "<html><head><title>Logon to SCALANCE X204-2</title></head><body>Logon</body></html>"
COMBO = "<html><head><title>Login</title></head><body>The WEB Management requires JavaScript to be enabled.</body></html>"
DEVICE = '<html><body><div deviceType="SCALANCE X204-2" /></body></html>'
GENERIC = "<html><head><title>Welcome</title></head><body>Hello</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        dev = path == "/main.mwp" and parse_qs(u.query).get("op") == ["2"]
        if MODE == "echo":
            return self._send(200, LOGON)
        if path == "/" and MODE == "vuln":
            return self._send(200, LOGON)
        if MODE == "digestall" or (path == "/" and MODE == "digest"):
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Digest realm="SCALANCE X204-2", nonce="abc"'})
        if MODE == "combo":
            if path == "/":
                return self._send(200, COMBO)
            if dev:
                return self._send(200, DEVICE)
        if MODE == "devonly" and dev:
            return self._send(200, DEVICE)
        if MODE in ("partial", "devonly") and path == "/":
            return self._send(200, GENERIC)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
