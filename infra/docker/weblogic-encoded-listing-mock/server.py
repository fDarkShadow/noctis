#!/usr/bin/env python3
"""WebLogic encoded-path directory listing mock. WLS_LIST_MODE: vuln (/%00/ lists the root), patched (plain pages),
echo (every path, root included, is a listing -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WLS_LIST_MODE", "patched")
LISTING = b"<html><title>Directory Listing Of /</title><body>index.html</body></html>\n"
HOME = b"<html><body>Welcome</body></html>\n"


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
        if MODE == "echo":
            return self._send(200, LISTING)
        if MODE == "vuln" and self.path == "/%00/":
            return self._send(200, LISTING)
        if self.path == "/":
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
