#!/usr/bin/env python3
"""OpenCart error log mock. OCL_MODE: vuln (system/logs/error.txt served) | patched (403) |
echo (every path answers the same PHP notice -> the absent-file control suppresses it).
OCL_DIR: install folder, default "/shop" ("" = web root)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OCL_MODE", "patched")
DIR = os.environ.get("OCL_DIR", "/shop")
LOG = "2013-12-02 10:11:12 - PHP Notice:  Undefined index: route in /var/www/store/index.php on line 12\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LOG)
        if p == DIR + "/system/logs/error.txt":
            return self._send(200, LOG) if MODE == "vuln" else self._send(403, "Forbidden")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
