#!/usr/bin/env python3
"""bSecure (CVE-2025-52830): the plugin readme. The fixed release still declares "Stable tag: 1.7.9".

BSECURE_MODE: vuln | patched | version (vulnerable release whose injection does not answer) | other (site without the plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BSECURE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(length).decode("utf-8", "replace"))

    def _handle(self, body):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body>Another site</body></html>")
            return
        if path == "/wp-content/plugins/bsecure/readme.txt":
            log = "= 1.7.9 May 1, 2025 =\n* Update\n"
            if MODE == "patched":
                log += "\n= 1.8.0 October 09, 2025 =\n* 1.8.0 Released\n"
            self._send(200, "=== bSecure - Your Universal Checkout ===\nStable tag: 1.7.9\n\n== Changelog ==\n\n" + log, "text/plain")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
