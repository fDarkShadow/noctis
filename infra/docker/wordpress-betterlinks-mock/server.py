#!/usr/bin/env python3
"""BetterLinks README.txt for CVE-2023-45104 .

MODE: vuln (1.6.0, export needs a session) | old (1.5.0, anonymous export) | patched (1.6.1)."""
import os
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("BETTERLINKS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/betterlinks/README.txt":
            version = {"vuln": "1.6.0", "old": "1.5.0"}.get(MODE, "1.6.1")
            text = "=== BetterLinks - Shorten, Track and Manage any URL ===\nStable tag: %s\n" % version
            return self._send(200, text, "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "old" and self.path == "/wp-admin/admin-post.php?page=betterlinks-settings&export=1":
            name = 'attachment; filename="Sample-file.%s.csv";' % date.today().isoformat()
            return self._send(200, "ID;link_title;short_url\n", "application/csv", [("Content-Disposition", name)])
        return self._send(200, "", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
