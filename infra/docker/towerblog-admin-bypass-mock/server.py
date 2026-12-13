#!/usr/bin/env python3
"""TowerBlog admin cookie bypass mock. TB_MODE: vuln (cookie TowerBlog_LoggedIn=1 shows the admin page under /towerblog),
patched (admin needs a real login), open (admin page shown to everybody -> no-cookie control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("TB_MODE", "patched")
ADMIN = b"<html><head><title>TowerBlog &gt;&gt; admin</title></head><body>Admin</body></html>"
LOGIN = b"<html><head><title>TowerBlog &gt;&gt; login</title></head><body>Login</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/towerblog/index.php":
            return self._send(404, b"Not found")
        if "x=admin" in u.query:
            cookie = self.headers.get("Cookie") or ""
            if MODE == "open" or (MODE == "vuln" and "TowerBlog_LoggedIn=1" in cookie):
                return self._send(200, ADMIN)
            return self._send(200, LOGIN)
        self._send(200, b"<html><title>TowerBlog</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
