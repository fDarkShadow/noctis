#!/usr/bin/env python3
"""Easy Invoice 2.1.19 / 2.1.20 mock: readme only. MODE: vuln, patched, other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
README = "/wp-content/plugins/easy-invoice/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "2.1.20" if MODE == "patched" else "2.1.19"
        name = "Some Other Plugin" if MODE == "other" else "Easy Invoice - Invoice, Quote and Payments"
        return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))

    def do_GET(self):
        if urlsplit(self.path).path == README:
            return self._readme()
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
