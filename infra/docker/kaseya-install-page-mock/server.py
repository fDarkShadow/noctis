#!/usr/bin/env python3
"""Kaseya VSA installer page mock. KASEYA_IP_MODE: vuln (/install/kaseya.html shows the settings), patched (404),
echo (every /install/ page shows them -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KASEYA_IP_MODE", "patched")
PAGE = (b"<html><script>var IFX_INSTALLED_VERSION = '7.0.0.0';\nvar SUPPORTDIR = 'C:\\Kaseya\\Support';</script></html>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" and path.startswith("/install/"):
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/install/kaseya.html":
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
