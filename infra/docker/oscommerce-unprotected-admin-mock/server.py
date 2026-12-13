#!/usr/bin/env python3
"""osCommerce admin mock under /catalog/admin. OA_MODE: vuln (admin pages open), patched (401), echo (admin page for any
admin/*.php path -> random-page control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OA_MODE", "patched")
ADMIN = (b'<html><body><a href="http://host/catalog/admin/configuration.php?gID=1&selected_box=configuration&osCAdminID=abc123">'
         b'Configuration</a></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", extra=None):
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if not p.startswith("/catalog/admin/") or not p.endswith(".php"):
            return self._send(404, b"Not found")
        if MODE == "patched":
            return self._send(401, b"Unauthorized", {"WWW-Authenticate": 'Basic realm="Admin"'})
        if MODE == "echo" or p == "/catalog/admin/customers.php":
            return self._send(200, ADMIN)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
