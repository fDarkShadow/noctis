#!/usr/bin/env python3
"""mooSocial Store plugin mock (CVE-2018-25371), reconstructed from the advisory.

STORE_MODE=vuln evaluates an appended " AND a=b" condition; patched casts the id to a number.
MODE=strict rejects any suffix, MODE=other serves another product on the home page.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN = os.environ.get("STORE_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
PRODUCT = "/stores/product/noctis-shirt-65"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if path == "/":
            if MODE == "other":
                return self._send(200, "<title>Shop</title>")
            return self._send(200, '<title>Community</title><a href="http://www.moosocial.com">mooSocial</a>>mooSocial')
        if path == "/stores":
            return self._send(200, f'<title>Stores</title><a href="{PRODUCT}">Shirt</a>')
        if path.startswith(PRODUCT):
            suffix = path[len(PRODUCT):]
            if suffix and MODE == "strict":
                return self._send(404, "<title>Not found</title>")
            m = re.fullmatch(r" AND (\d+)=(\d+)", suffix)
            if suffix and VULN and m and m.group(1) != m.group(2):
                return self._send(200, "<title>Product not found</title>")
            return self._send(200, "<title>Noctis shirt</title><h1>Noctis shirt</h1>")
        self._send(404, "<title>Not found</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
