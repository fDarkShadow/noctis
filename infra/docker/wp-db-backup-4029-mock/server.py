#!/usr/bin/env python3
"""Database Backup for WordPress mock (CVE-2026-4029). vuln processes the download request, patched refuses, echo reflects it."""
import os
import html
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WPDB4029_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("backup", [""])[0]
        if url.path != "/" or not name:
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "<p>File not found: " + html.escape(self.path) + "</p>")
        if MODE == "vuln":
            return self._send(500, '<div class="wp-die-message">File not found:&nbsp;<strong>' + html.escape(name)
                              + "</strong><br /></div>")
        self._send(500, '<div class="wp-die-message">You are not allowed to perform backups.<br /></div>')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
