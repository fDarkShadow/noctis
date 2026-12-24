#!/usr/bin/env python3
"""Mock of the SEO LAT Auto Post plugin behind WordPress (CVE-2024-12252).

SEOLAT_MODE: vuln (active 2.2.1), inactive (files only), patched (fixed 2.2.2), other (another plugin),
catchall (the same JSON on every path). The remote_update action is answered with 500: the feed must never call it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SEOLAT_MODE", "patched")
PREFIX = os.environ.get("SEOLAT_PREFIX", "")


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
        version = "2.2.2" if MODE == "patched" else "2.2.1"
        info = '{"plugin_version":"%s","php_version":"8.1.32","wp_version":"6.7.2"}' % version
        if MODE == "catchall":
            return self._send(200, info, "application/json")
        if url.path == PREFIX + "/wp-content/plugins/seo-beginner-auto-post/readme.txt":
            title = "Another Auto Post" if MODE == "other" else "SEO LAT Auto Post"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version))
        if url.path == PREFIX + "/wp-admin/admin-ajax.php":
            if "action=remote_update" in url.query:
                return self._send(500, "must not be called")
            if url.query == "action=get_pbn_info" and MODE in ("vuln", "patched", "other"):
                return self._send(200, info, "application/json")
            return self._send(400, "0")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
