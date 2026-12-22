#!/usr/bin/env python3
"""Transbank Webpay readme mock. MODE: vuln (1.13.0), patched (1.14.0), other."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/transbank-webpay-plus-rest/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Transbank Webpay"
            version = "1.14.0" if MODE == "patched" else "1.13.0"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
