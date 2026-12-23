#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("ALLY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        error = parse_qs(url.query).get("login_error", [""])[0]
        if url.path not in ("/", "/login/"):
            return self._send(404, "Not found")
        if MODE == "vuln" and url.path == "/login/" and "md5(31337)" in error:
            error = md5(b"31337").hexdigest()
        else:
            error = error.replace("<", "&lt;").replace(">", "&gt;")
        self._send(200, '<html><div class="accessally-login"><p>%s</p></div></html>' % error)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
