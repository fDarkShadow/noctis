#!/usr/bin/env python3
"""Hide My WP Lite (CVE-2026-13347): he_wrapper_js / he_wrapper_css file read.
HWL_READ=off keeps a vulnerable readme while the Hide Elementor option is off."""
import os
import re
import time
from base64 import b64decode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("HWL_MODE", "patched") == "vuln"
READ = VULN and os.environ.get("HWL_READ", "on") == "on"
VERSION = "1.3" if VULN else "1.4"
README = f"=== Hide My WP Lite ===\nStable tag: {VERSION}\n\nSample plugin readme.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        wrapped = query.get("he_wrapper_js") or query.get("he_wrapper_css")
        if url.path == "/wp-content/plugins/hide-wp-login/readme.txt":
            self._send(200, README)
        elif READ and url.path == "/" and wrapped and wrapped[0].endswith("../etc/passwd"):
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "application/javascript")
        else:
            self._send(200 if url.path == "/" else 404, "<html><body>Sample site</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
