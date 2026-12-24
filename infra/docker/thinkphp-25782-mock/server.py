#!/usr/bin/env python3
"""ThinkPHP 5.0 _method=__construct filter injection (CVE-2019-25782).

THINKPHP_MODE=vuln    : the captcha route runs md5 + printf on server[REQUEST_METHOD]
THINKPHP_MODE=patched : the request is routed normally
THINKPHP_MODE=echo    : the request body is reflected, nothing runs
"""
import hashlib
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("THINKPHP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    def do_POST(self):
        body = self._body()
        form = parse_qs(body)
        token = form.get("server[REQUEST_METHOD]", [""])[0]
        page = "<html><title>System Error</title></html>"
        if MODE == "echo":
            self._send(200, body)
        elif (
            MODE == "vuln"
            and self.path == "/index.php?s=captcha"
            and form.get("_method") == ["__construct"]
            and form.get("filter[]") == ["md5", "printf"]
        ):
            self._send(200, hashlib.md5(token.upper().encode()).hexdigest() + page)
        else:
            self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
