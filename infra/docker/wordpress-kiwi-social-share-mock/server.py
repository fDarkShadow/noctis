#!/usr/bin/env python3
"""Kiwi Social Share (CVE-2024-3228). KIWI_MODE: vuln, patched, nopost (2.1.7 files, no protected post),
nopin (2.1.7 bar without a Pinterest button)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KIWI_MODE", "patched")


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
        path, _, query = self.path.partition("?")
        if path == "/wp-content/plugins/kiwi-social-share/readme.txt":
            version = "2.1.8" if MODE == "patched" else "2.1.7"
            return self._send(200, "=== Social Sharing Plugin - Kiwi ===\nStable tag: " + version + "\n\n== Changelog ==\n\n= " + version + " =\n* notes\n")
        if path == "/" and query.startswith("rest_route=/wp/v2/posts"):
            protected = "false" if MODE == "nopost" else "true"
            return self._send(200, '[{"id":1,"content":{"protected":false}},{"id":10,"content":{"protected":%s}}]' % protected, "application/json")
        if path == "/" and query == "p=10":
            pin = '<li><a class="kiwi-nw-pinterest" href="https://pinterest.com/pin/create/button/?url=x&#038;description=Protected+text">Pin</a></li>'
            if MODE == "nopin":
                pin = '<li><a class="kiwi-nw-facebook">Share</a></li>'
            bar = "" if MODE == "patched" else '<ul class="kiwi-article-bar rect kiwi-article-bar-center ">' + pin + "</ul>"
            return self._send(200, '<form class="post-password-form"></form>' + bar, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
