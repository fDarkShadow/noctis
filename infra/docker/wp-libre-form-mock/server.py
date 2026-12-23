#!/usr/bin/env python3
"""WP Libre Form (CVE-2026-118423): vuln (1.5 changelog), asset (changelog blocked, 1.5 script), patched (1.4.3), other, catchall."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WPLF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        readme = "=== WP Libre Form ===\nContributors: Zuige\nStable tag: 1.4.3\n"
        ver = "1.4.3" if MODE == "patched" else "1.5.0.1"
        home = '<html><body><script src="/wp-content/plugins/wp-libre-form/assets/scripts/wplf-form.js?ver=%s"></script></body></html>' % ver
        if MODE == "catchall":
            self._send(200, "<html><body># 1.5 release notes</body></html>")
        elif MODE == "other":
            self._send(404, "Not found")
        elif path == "/wp-content/plugins/wp-libre-form/readme.txt":
            self._send(200, readme, "text/plain")
        elif path == "/wp-content/plugins/wp-libre-form/CHANGELOG.md" and MODE == "vuln":
            self._send(200, "# 1.5\n- Better client side JavaScript bundle\n", "text/markdown")
        elif path == "/":
            self._send(200, home)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
