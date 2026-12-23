#!/usr/bin/env python3
"""Grand News theme style.css (CVE-2026-42705). GN_PREFIX: WordPress sub-directory. GN_VARIANT: other (a different theme under the same path)."""
import os
import re
import time
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("GN_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GN_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode(errors="replace")

    def do_GET(self):
        prefix = os.environ.get("GN_PREFIX", "")
        if urlsplit(self.path).path == prefix + "/wp-content/themes/grandnews/style.css":
            name = "Another News" if VARIANT == "other" else "Grand News"
            ver = "3.4" if VULN else "3.5"
            return self._send(200, f"/*\nTheme Name: {name}\nTheme URI: https://themes.themegoods.com/grandnews/\nVersion: {ver}\n*/\n", "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
