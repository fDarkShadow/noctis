#!/usr/bin/env python3
"""TP-Link Megapixel camera web mock. TPM_MODE: vuln (admin/admin returns the parameters) | patched (admin needs another
password) | acceptall (every Basic login succeeds -> the random-password control suppresses it) | open (no
authentication -> the anonymous control suppresses it)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("TPM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/cgi-bin/admin/param":
            return self._send(404, "Not found")
        auth = self.headers.get("Authorization") or ""
        try:
            cred = base64.b64decode(auth.split(" ", 1)[1]).decode("latin-1") if auth.startswith("Basic ") else None
        except Exception:
            cred = None
        if MODE == "open" or (cred is not None and (MODE == "acceptall" or (MODE == "vuln" and cred == "admin:admin"))):
            return self._send(200, "root.General.Brand.ProdFullName=Wireless N Camera\nroot.Properties.Firmware.Version=1.2.3\n")
        self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Megapixel Camera"')])

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
