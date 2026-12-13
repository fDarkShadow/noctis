#!/usr/bin/env python3
"""My Dealer CMS admin/process.php mock. DEALER_MODE: vuln (injected login redirects to admin.php, wrong login to
index.php), patched (always index.php), acceptall (every login redirects to admin.php -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("DEALER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, loc=None):
        self.send_response(code)
        if loc:
            self.send_header("Location", loc)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        d = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        if self.path != "/admin/process.php":
            return self._send(404, b"Not found")
        u = (d.get("username") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and "' or '" in u):
            return self._send(302, b"", "admin.php")
        self._send(302, b"", "index.php?error=1")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
