#!/usr/bin/env python3
"""XStore WordPress theme mock (CVE-2026-3326).

XSTORE_MODE: vuln (9.7.2, search term concatenated into SQL), patched (9.7.3), slow (9.7.3, every
search takes 4 s whatever the term: must not be reported), other (another theme).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSTORE_MODE", "patched")
PREFIX = os.environ.get("XSTORE_PREFIX", "")
VERSION = "9.7.2" if MODE == "vuln" else "9.7.3"
NAME = "Storefront" if MODE == "other" else "XStore"
SLEEP = re.compile(r"'\)\s*AND \(SELECT \d+ FROM \(SELECT\(SLEEP\((\d)\)\)\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/themes/xstore/style.css":
            self._send(200, f"/*\nTheme Name: {NAME}\nVersion: {VERSION}\nText Domain: xstore\n*/\n", "text/css")
        elif url.path == PREFIX + "/":
            term = parse_qs(url.query).get("s", [""])[0]
            match = SLEEP.search(term)
            if MODE == "vuln" and match:
                time.sleep(int(match.group(1)))
            elif MODE == "slow" and term:
                time.sleep(4)
            self._send(200, "<html><body>Search results</body></html>")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
