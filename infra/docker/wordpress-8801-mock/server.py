#!/usr/bin/env python3
# Mock for WordPress Paid Memberships Pro <= 1.7.14 getfile traversal (CVE-2014-8801).
#
#   vuln    : wp-admin/admin-ajax.php?action=getfile&<path> reads <path> relative to the
#             plugin directory (wp-content/plugins/paid-memberships-pro/...) with no
#             sanitising, so "/../../../../wp-config.php" leaks the config. A missing file
#             gives an empty 200 body.
#   patched : the fixed plugin only serves files below its own directory; the same request
#             answers an empty 200 body.
#   WP8801_BASE=/wordpress : WordPress installed under that directory (default: web root).
#   WP8801_MODE=catchall   : every request answers wp-config.php content (honeypot control).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WP8801_MODE", "patched") in ("vuln", "catchall")
CATCHALL = os.environ.get("WP8801_MODE", "") == "catchall"
BASE = os.environ.get("WP8801_BASE", "").rstrip("/")

WP_CONFIG = (
    "<?php\n"
    "define( 'DB_NAME', 'wordpress_db' );\n"
    "define( 'DB_USER', 'wp_user' );\n"
    "define( 'DB_PASSWORD', 's3cr3t_pw' );\n"
    "define( 'DB_HOST', 'localhost' );\n"
)
FRONT = "<!DOCTYPE html><html><head><title>My WordPress Site</title></head><body>Hello</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        path, _, query = raw.partition("?")
        if CATCHALL:
            return self._send(200, WP_CONFIG)
        if path == BASE + "/wp-admin/admin-ajax.php" and query.startswith("action=getfile"):
            target = query.split("&", 1)[1] if "&" in query else ""
            if VULN_MODE and target.endswith("/wp-config.php") and "../" in target:
                return self._send(200, WP_CONFIG)
            return self._send(200, "")
        if path in (BASE + "/", BASE or "/"):
            return self._send(200, FRONT)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
