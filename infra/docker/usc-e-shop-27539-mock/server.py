#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WELCART_MODE", "patched")
README = "=== Welcart e-Commerce ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Changes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        prefix = "/blog" if MODE == "subdir" else ""
        if url.path == prefix + "/wp-content/plugins/usc-e-shop/readme.txt":
            version = "2.11.32" if MODE in ("patched", "catchall", "slow") else "2.11.31"
            text = README % (version, version)
            if MODE == "other":
                text = "=== Some Other Plugin ===\nStable tag: 1.0\n"
            return self._send(200, text)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
