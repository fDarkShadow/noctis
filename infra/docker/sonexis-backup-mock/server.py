#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# SONEXIS_MODE: vuln (settings page served), patched (redirect to login), echo (every path serves the page)
MODE = os.environ.get("SONEXIS_MODE", "patched")
PAGE = ("<html><head><Title>Upload Backup</Title></head><body><form>External Location for Download"
        "<br>User ID: <input><br>Password: <input></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, PAGE)
        if self.path == "/admin/backup/settings.asp":
            if MODE == "vuln":
                return self._send(200, PAGE)
            return self._send(302, "", {"Location": "/login.asp"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
