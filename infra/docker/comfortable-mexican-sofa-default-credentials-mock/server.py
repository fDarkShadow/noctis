#!/usr/bin/env python3
"""ComfortableMexicanSofa admin mock (HTTP Basic). COMFY_MODE: vuln (/admin accepts username:password), cmsadmin
(same under /cms-admin), patched (every login refused), acceptall (every login accepted -> random-login control
suppresses)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("COMFY_MODE", "patched")
ADMIN = "/cms-admin" if MODE == "cmsadmin" else "/admin"
PAGE = b"<html><head><title>ComfortableMexicanSofa CMS Engine</title></head><body><h2>New Site</h2></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != ADMIN + "/sites/new":
            return self._send(404, b"Not found")
        auth = self.headers.get("Authorization") or ""
        cred = ""
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode("latin-1")
            except Exception:
                cred = ""
        if (MODE == "acceptall" and cred != "") or (MODE in ("vuln", "cmsadmin") and cred == "username:password"):
            return self._send(200, PAGE)
        self._send(401, b"HTTP Basic: Access denied.", [("WWW-Authenticate", 'Basic realm="Application"')])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
