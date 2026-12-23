#!/usr/bin/env python3
"""Version marker of the login-with-azure WordPress plugin (CVE-2026-2628).

LOT293_MODE     vuln (2.2.5) | patched (2.2.7) | other (same path, another plugin)
LOT293_VERSION  overrides the announced version
LOT293_DIR      sub-directory the WordPress site is installed in
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LOT293_MODE", "patched")
VERSION = os.environ.get("LOT293_VERSION") or ("2.2.7" if MODE == "patched" else "2.2.5")
DIR = os.environ.get("LOT293_DIR", "")
HEAD = "Another Plugin" if MODE == "other" else "All-in-One Microsoft 365 & Entra ID / Azure AD SSO Login"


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
        if urlsplit(self.path).path == DIR + "/wp-content/plugins/login-with-azure/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (HEAD, VERSION), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
