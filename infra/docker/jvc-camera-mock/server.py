#!/usr/bin/env python3
# Mock for the JVC network camera web service (HTTP Basic, default account admin / jvc).
#
# JVC_MODE
#   vuln       : admin / jvc is accepted (200), anything else gets 401.
#   patched    : the default password is refused (401).
#   acceptall  : any credentials are accepted (200).
#   other      : not a JVC camera (another Server header), admin / jvc accepted.
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JVC_MODE", "patched")
SERVER = "JVC VN-C215 API Server" if MODE != "other" else "Acme Web Server"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _ok(self):
        auth = self.headers.get("Authorization") or ""
        if MODE == "acceptall":
            return auth.startswith("Basic ")
        if not auth.startswith("Basic "):
            return False
        try:
            user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
        except Exception:
            return False
        return MODE in ("vuln", "other") and user == "admin" and pw == "jvc"

    def do_GET(self):
        if self._ok():
            return self._send(200, "<html><body>Camera</body></html>")
        self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="Camera"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
