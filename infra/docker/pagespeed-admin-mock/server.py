#!/usr/bin/env python3
"""PageSpeed admin pages mock. PAGESPEED_MODE: vuln (/pagespeed_admin/ serves the admin page), patched (403),
echo (every path serves the admin page -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PAGESPEED_MODE", "patched")
PAGE = b"<html><head><title>Admin</title></head><body><b>Pagespeed Admin</b><p>Statistics</p></body></html>"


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
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/pagespeed_admin/":
            return self._send(200, PAGE)
        self._send(403 if path.startswith("/pagespeed") else 404, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
