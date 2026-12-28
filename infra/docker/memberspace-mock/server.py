#!/usr/bin/env python3
"""MemberSpace notification partial (CVE-2024-13727, CVE-2025-26874).

MS_MODE    vuln (2.1.13: notification_type echoed raw) or patched (2.1.14: direct access dies on an undefined function)
MS_PREFIX  directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MS_MODE", "patched")
PREFIX = os.environ.get("MS_PREFIX", "")
PARTIAL = "/wp-content/plugins/memberspace/admin/partials/notification-bar.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + PARTIAL:
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(200, '<div class="notice notice-<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined function sanitize_text_field()')
        query = parse_qs(url.query)
        kind = query.get("notification_type", [""])[0]
        message = query.get("notification", [""])[0].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self._send(200, f'<div class="notice notice-{kind} is-dismissible">\n\t<p>{message}</p>\n</div>\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
