#!/usr/bin/env python3
"""WordPress Last Viewed Posts mock (CVE-2024-3070).

LVP_MODE: vuln (1.0.0, deserializes the cookie), patched (1.0.1, objects stay opaque), old
(0.7.3, readme only), echo (reflects the cookie header), absent (plugin not installed).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("LVP_MODE", "patched")
VERSIONS = {"vuln": "1.0.0", "patched": "1.0.1", "old": "0.7.3"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        cookie = unquote(self.headers.get("Cookie") or "")
        if MODE == "echo":
            self._send(200, cookie)
            return
        if path == "/wp-content/plugins/last-viewed-posts/readme.txt" and MODE in VERSIONS:
            title = "Last Viewed Posts" if MODE == "old" else "Last Viewed Posts by WPBeginner"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSIONS[MODE]), "text/plain")
        elif path == "/":
            title = re.search(r'O:8:"stdClass":2:\{s:2:"ID";i:\d+;s:10:"post_title";s:\d+:"([a-z0-9]+)";\}', cookie)
            settings = '{"save_url":false,"legacy":false}'
            if MODE == "vuln" and title:
                settings = '{"save_url":false,"legacy":{"posts":[{"id":1,"url":"/?p=999999999","title":"%s"}]}}' % title[1]
            self._send(200, "<script>amViewLastPosts.settings = %s;</script>" % settings)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
