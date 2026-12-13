#!/usr/bin/env python3
"""QuickPHP trailing-dot mock. QP_MODE: vuln ("/index.php." returns the script source), patched (trailing dot -> 404),
echo (every path ending in a dot returns source-like content -> absent-script control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("QP_MODE", "patched")
SRC = b"<?php\n$db = 'example';\necho 'hello';\n?>"
OUT = b"<html><body>hello</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/index.php":
            return self._send(200, OUT)
        if p.endswith("."):
            if MODE == "echo":
                return self._send(200, SRC, "application/octet-stream")
            if MODE == "vuln" and p == "/index.php.":
                return self._send(200, SRC, "application/octet-stream")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
