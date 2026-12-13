#!/usr/bin/env python3
"""ExaGrid web interface mock. EXG_MODE: vuln (support/support accepted on POST /init), patched (refused),
acceptall (any Basic credentials accepted -> random-password control suppresses)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EXG_MODE", "patched")
ASSETS = (b"<?xml version=\"1.0\"?><IsysMessage><body><action>listAssetsResponse</action>"
          b"<asset>Repository name: Repo1</asset></body></IsysMessage>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", extra=()):
        self.send_response(code)
        self.send_header("Server", "ExaGrid")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, b"<html><title>ExaGrid</title></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        if self.path != "/init":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        auth = self.headers.get("Authorization") or ""
        cred = ""
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode("latin-1")
            except Exception:
                cred = ""
        if MODE == "acceptall" and cred or (MODE == "vuln" and cred == "support:support"):
            return self._send(200, ASSETS)
        self._send(401, b"Unauthorized", [("WWW-Authenticate", "Basic realm=\"ExaGrid\"")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
