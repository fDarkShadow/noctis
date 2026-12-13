#!/usr/bin/env python3
"""WordPress Cloudsafe365 plugin cs365_edit.php file disclosure mock.

WPCS_MODE: vuln (file=.../wp-config.php returns the file), patched (path is refused), echo (always returns it)
WPCS_DIR: directory WordPress is served under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WPCS_MODE", "patched")
DIR = os.environ.get("WPCS_DIR", "").rstrip("/")
CONFIG = "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'x');\ndefine('DB_HOST', 'localhost');\n"
PLUGIN = DIR + "/wp-content/plugins/cloudsafe365-for-wp/admin/editor/cs365_edit.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != PLUGIN:
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, CONFIG)
        path = parse_qs(u.query).get("file", [""])[0]
        if MODE == "vuln" and path.endswith("wp-config.php"):
            return self._send(200, CONFIG)
        self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
