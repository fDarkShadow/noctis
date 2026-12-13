#!/usr/bin/env python3
"""HTTP PUT/DELETE mock. PD_MODE: vuln (PUT stores files under /uploads, GET serves them, DELETE removes them),
patched (PUT/DELETE answer 405), reflect (every GET reflects its request path in the body -> pre-PUT control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PD_MODE", "patched")
FILES = {}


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
        if MODE == "reflect":
            return self._send(200, ("<html>not found: %s</html>" % self.path).encode())
        if self.path in FILES:
            return self._send(200, FILES[self.path])
        self._send(404, b"Not found")

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n)
        if MODE == "vuln" and self.path.startswith("/uploads/"):
            FILES[self.path] = data
            return self._send(201, b"Created")
        self._send(405, b"Method Not Allowed")

    def do_DELETE(self):
        if MODE == "vuln" and self.path in FILES:
            del FILES[self.path]
            return self._send(204)
        self._send(405 if MODE != "vuln" else 404, b"No")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
