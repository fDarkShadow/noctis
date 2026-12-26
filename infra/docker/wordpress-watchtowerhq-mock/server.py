#!/usr/bin/env python3
"""WordPress with WatchTowerHQ.

WHT_MODE: vuln, patched, absent (plugin off, readme left), other (another plugin in the folder).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WHT_MODE", "patched")
VERSION = os.environ.get("WHT_VERSION") or ("3.10.4" if MODE == "patched" else "3.10.1")
TITLE = "Simple Monitor" if MODE == "other" else "WatchTowerHQ"
HOME = '<html><head><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css"></head></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("//"):
            return self.send(404, "Not found")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/watchtowerhq/readme.txt":
            return self.send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if url.path != "/":
            return self.send(404, "Not found")
        if query.get("rest_route") == ["/"]:
            names = '"wp\\/v2"' if MODE in ("absent", "other") else '"wp\\/v2","wht\\/v1"'
            return self.send(200, '{"namespaces":[%s]}' % names, "application/json")
        if "wht_login" in query and MODE == "patched":
            return self.send(500, "<p>Unauthorized access</p>")
        self.send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
