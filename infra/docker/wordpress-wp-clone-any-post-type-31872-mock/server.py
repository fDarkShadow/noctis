#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import parse_qs

# vuln: 3.7 clone hook. blocked: ajax filtered. zeroall: every ajax call answers 0. patched: 3.8. absent: no plugin.
MODE = os.environ.get("WP_CLONE_ANY_POST_TYPE_31872_MODE", "patched")
PREFIX = os.environ.get("WP_CLONE_ANY_POST_TYPE_31872_PREFIX", "")
VERSION = "3.7" if MODE != "patched" else "3.8"
README = "=== WP Clone any post type ===\nContributors: x\nStable tag: " + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Release.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "absent" and self.path == PREFIX + "/wp-content/plugins/wp-clone-any-post-type/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found", "text/html")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        action = parse_qs(raw).get("action", [""])[0]
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or MODE == "absent":
            self._send(404, "Not found", "text/html")
        elif MODE == "blocked":
            self._send(403, "Forbidden", "text/html")
        elif MODE == "zeroall" or action == "wcapt_wapty":
            # patched keeps the hook too: only the version keeps it from being probed.
            self._send(200, "0", "text/html")
        else:
            self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
