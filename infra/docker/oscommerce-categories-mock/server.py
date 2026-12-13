#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# OSC_MODE: vuln (categories.php/login.php skips the login check), patched (every admin URL redirects to login.php),
# open (the whole admin directory is served to anybody)
MODE = os.environ.get("OSC_MODE", "patched")
PAGE = ('<html><head><title>osCommerce Online Merchant Administration Tool</title></head><body>'
        '<a href="http://localhost/admin/index.php?gID=1&selected_box=configuration&osCAdminID=abc">Configuration</a>'
        '<span>Categories / Products</span></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if p.startswith("/admin/") and p.endswith(".php") or "/login.php" in p:
            if MODE == "open":
                return self._send(200, PAGE)
            if p.endswith("/login.php") and p != "/admin/login.php" and MODE == "vuln" and p == "/admin/categories.php/login.php":
                return self._send(200, PAGE)
            if p.startswith("/admin/"):
                return self._send(302, "", {"Location": "/admin/login.php"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
