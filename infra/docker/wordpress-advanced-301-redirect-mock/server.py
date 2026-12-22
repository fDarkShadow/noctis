#!/usr/bin/env python3
"""WordPress Advanced 301 and 302 Redirect mock: vuln, patched, noinject (affected release, request filtered), slow (patched, every page slow) or other (no plugin)."""
import os
import re
import time
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ADV301_MODE", "patched")
DIR = os.environ.get("ADV301_DIR", "")
VERSION = "1.7.0" if MODE in ("patched", "slow") else "1.6.9"
README = "=== Advanced 301 and 302 Redirect ===\nContributors: mock\nStable tag: " + VERSION + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "slow":
            time.sleep(4.5)
        if MODE != "other" and path == DIR + "/wp-content/plugins/advanced-301-and-302-redirect/readme.txt":
            self._send(200, README)
            return
        # Vulnerable query: a trailing backslash lets the next value run as SQL.
        sql = re.fullmatch(re.escape(DIR) + r"/\*\*/ UNION SELECT SLEEP\((\d)\)((?:,0){10})#\\", unquote(path))
        if MODE == "vuln" and sql:
            time.sleep(int(sql.group(1)))
        self._send(404, "<html><title>Page not found</title></html>", "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
