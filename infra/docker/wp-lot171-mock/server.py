#!/usr/bin/env python3
"""WordPress replies for the Multi Uploader for Gravity Forms, Paid Downloads and To Do List Member checks.

WP_PRODUCT picks the plugin. WP_MODE is vuln, patched, vuln_blocked (vulnerable version, handler refused),
other (a site without the plugin) or catchall (the vulnerable reply for every path and action).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "paid")
MODE = os.environ.get("WP_MODE", "patched")

# product: (plugin folder, readme title, vulnerable version, patched version)
PLUGINS = {
    "gf": ("gf-multi-uploader", "Multi Uploader for Gravity Forms", "1.1.9", "1.1.10"),
    "paid": ("paid-downloads", "Paid Downloads", "3.15", "3.16"),
    "todo": ("todo-lists-for-membership-sites", "To Do List Member", "1.6", "2.0.0"),
}
SLUG, TITLE, VULN, FIXED = PLUGINS[PRODUCT]
VERSION = FIXED if MODE == "patched" else VULN
BASE = f"/wp-content/plugins/{SLUG}"
FILES = '{"files":[{"name":"todolist_20140108150857.xml","size":1443,"deleteType":"DELETE"}]}'
UPLOAD_PAGE = "/wp-admin/admin.php?page=paid-downloads-add"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if path == f"{BASE}/readme.txt":
            return self._send(200, f"=== {TITLE} ===\nContributors: vendor\nStable tag: {VERSION}\n", "text/plain")
        if PRODUCT == "todo" and path.startswith(f"{BASE}/res/"):
            if MODE == "catchall" or (MODE == "vuln" and path == f"{BASE}/res/index.php"):
                return self._send(200, FILES, "text/plain;charset=UTF-8")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        action = parse_qs(body).get("ak_action", [""])[0]
        if MODE == "other":
            return self._send(200, "<html><body>A site about gardening.</body></html>")
        if PRODUCT == "paid" and urlsplit(self.path).path == "/wp-admin/admin-post.php":
            if MODE == "catchall" or (MODE == "vuln" and action == "paiddownloads_update_file"):
                return self._send(302, headers=[("Location", UPLOAD_PAGE)])
            return self._send(200)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
