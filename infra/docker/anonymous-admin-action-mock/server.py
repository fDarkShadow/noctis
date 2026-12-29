#!/usr/bin/env python3
"""WordPress with WooTumblog (CVE-2025-31729) or Widget Manager Light (CVE-2025-31768).

MOCK_PLUGIN: tumblog or widgets. MOCK_MODE: vuln, patched (handler refuses anonymous callers,
newer readme), inactive (readme only), catchall (every POST answers OK and redirects).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "tumblog")
MODE = os.environ.get("MOCK_MODE", "patched")
README = {
    "tumblog": ("woo-tumblog", "=== WooTumblog ===\r\nStable tag: {}\r\n", "2.1.4", "2.2.0"),
    "widgets": ("widget-manager-light", "=== Widget Manager Light ===\r\nStable tag: {}\r\n", "1.18", "1.19"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, text, old, new = README[PLUGIN]
        if self.path == f"/wp-content/plugins/{slug}/readme.txt" and MODE != "catchall":
            return self._send(200, text.format(new if MODE == "patched" else old))
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if MODE == "catchall":
            return self._send(302, "OK", [("Location", "admin.php?page=otw-sbm")])
        action = form.get("action", [""])[0]
        if self.path == "/wp-admin/admin-ajax.php":
            if MODE == "vuln" and PLUGIN == "tumblog" and action == "woo_tumblog_post":
                return self._send(200, "OK")
            return self._send(400, "0")
        if self.path == "/wp-admin/admin-post.php":
            if MODE == "vuln" and PLUGIN == "widgets" and "otw_wml_action" in form:
                return self._send(302, "", [("Location", "admin.php?page=otw-sbm")])
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
