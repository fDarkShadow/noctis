#!/usr/bin/env python3
"""Readymade Unilevel MLM product-details.php mock (CVE-2024-58393).
MLM_MODE: vuln (runs SLEEP) | patched (id cast to int) | slow (every injected request is slow) | other (another shop that sleeps) |
throttle (every request from the second injected one on is slow)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MLM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    seen = 0

    def do_GET(self):
        if not self.path.startswith("/product-details.php?id="):
            return self._send(404, "Not Found")
        m = re.search(r"SLEEP\((\d+)\)", self.path)
        if m and MODE in ("vuln", "other"):
            time.sleep(int(m.group(1)))
        elif m and MODE == "slow":
            time.sleep(6)
        elif m and MODE == "throttle":
            Handler.seen += 1
            if Handler.seen > 1:
                time.sleep(6)
        marker = "" if MODE == "other" else '<input name="user_login_id"><a href="#">Products</a>'
        self._send(200, "<html>" + marker + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
