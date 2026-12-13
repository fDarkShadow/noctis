#!/usr/bin/env python3
"""EZsite Forum database download mock under /forum. EZSITE_MODE: vuln (/forum/Database/EZsiteForum.mdb is served),
patched (404), echo (every /Database/*.mdb path is served -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EZSITE_MODE", "patched")
DB = b"\x00\x01\x00\x00Standard Jet DB\x00\x00\x00\x00\x00\x00\x00\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" and path.startswith("/forum/Database/") and path.endswith(".mdb"):
            return self._send(200, DB, "application/octet-stream")
        if MODE == "vuln" and path == "/forum/Database/EZsiteForum.mdb":
            return self._send(200, DB, "application/octet-stream")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
