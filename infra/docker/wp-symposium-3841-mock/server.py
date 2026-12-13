#!/usr/bin/env python3
"""WP Symposium get_profile_avatar.php uid XSS mock (CVE-2011-3841).

SYMPOSIUM_MODE: vuln (uid printed unencoded) | patched (HTML-encoded) | echo (honeypot: every path
prints every query value unencoded)
SYMPOSIUM_BASE: WordPress base path, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SYMPOSIUM_MODE", "patched")
BASE = os.environ.get("SYMPOSIUM_BASE", "").rstrip("/")
SCRIPT = BASE + "/wp-content/plugins/wp-symposium/uploadify/get_profile_avatar.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        uid = params.get("uid", "")
        if MODE != "vuln":
            uid = html.escape(uid)
        self._send(200, "<html><body>%s</body></html>" % uid)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
