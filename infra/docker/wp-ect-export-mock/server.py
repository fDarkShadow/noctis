#!/usr/bin/env python3
"""WP Export Categories & Taxonomies mock: the export form posted to wp-admin/admin-post.php.

ECT_MODE: vuln (anonymous export), patched (login required, empty reply), inactive (readme only, no handler),
catchall (every POST returns an export file, which must not be reported). ECT_PREFIX: subdirectory of WordPress.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ECT_MODE", "patched")
PREFIX = os.environ.get("ECT_PREFIX", "")
README = b"=== WP Export Categories & Taxonomies ===\nStable tag: 1.0.3\n"
WXR = (b'<?xml version="1.0" encoding="UTF-8" ?>\n<!-- This is a WordPress eXtended RSS file -->\n'
       b'<rss version="2.0"><channel><title>lab</title><wp:wxr_version>1.2</wp:wxr_version></channel></rss>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/wp-export-categories-taxonomies/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, b"Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path != PREFIX + "/wp-admin/admin-post.php":
            self._send(404, b"Not found")
        elif MODE == "catchall" or (MODE == "vuln" and form.get("option_page") == ["ect_settings"]):
            self._send(200, WXR, "text/xml")
        else:
            self._send(200, b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
