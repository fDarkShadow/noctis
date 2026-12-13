#!/usr/bin/env python3
"""MyBB shutdown_functions mock. MYBB_MODE: vuln | patched | echo (phpinfo title on every request -> the plain-request
control suppresses it). MYBB_VIA: both (default) | cookie | query. MYBB_DIR: install folder, default /forum."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("MYBB_MODE", "patched")
VIA = os.environ.get("MYBB_VIA", "both")
DIR = os.environ.get("MYBB_DIR", "/forum")
FUNC = "shutdown_functions[0][function]=phpinfo"
INFO = "<html><head><title>phpinfo()</title></head><body>PHP Version</body></html>"
PAGE = "<html><head><title>Forum Index</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, INFO)
        if u.path not in (DIR + "/", DIR + "/index.php"):
            return self._send(404, "Not found")
        cookie = unquote(self.headers.get("Cookie") or "")
        query = unquote(u.query)
        hit = (VIA in ("both", "cookie") and FUNC in cookie) or (VIA in ("both", "query") and FUNC in query)
        self._send(200, INFO if MODE == "vuln" and hit else PAGE)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
