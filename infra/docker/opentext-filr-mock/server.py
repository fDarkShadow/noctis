#!/usr/bin/env python3
"""OpenText Filr web login and public REST resource (CVE-2026-3266).

FILR_MODE     vuln (25.1.2) | patched (25.1.3)
FILR_VERSION  overrides productVersion
FILR_VARIANT  "" | legacy (only the legacy login action serves the page) | other (another product
              publishing the same REST field)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FILR_MODE", "patched")
VERSION = os.environ.get("FILR_VERSION") or ("25.1.2" if MODE == "vuln" else "25.1.3")
VARIANT = os.environ.get("FILR_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        title = "Portal" if VARIANT == "other" else "OpenText Filr"
        page = "<html><head><title>%s</title></head><body>Login</body></html>" % title
        if u.path == "/filr/" and VARIANT != "legacy":
            return self._send(200, page)
        if u.path == "/ssf/a/do" and "action=__login" in u.query:
            return self._send(200, page)
        if u.path == "/rest/public":
            return self._send(200, '{"productName":"Filr","productVersion":"%s"}' % VERSION, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
