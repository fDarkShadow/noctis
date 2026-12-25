#!/usr/bin/env python3
"""Traq admin control panel access-control mock (CVE-2011-10013).

TRAQ_MODE:
  vuln      admincp/plugins.php sends the admin plugin page to anonymous visitors (200)
  redirect  same page, but sent with "302 Location: login.php" (server with output buffering)
  patched   "302 Location: login.php" and an empty body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRAQ_MODE", "patched")

ADMIN = (
    "<html><head><title>Traq AdminCP / Plugins</title></head><body>"
    '<a href="plugins.php?install">Install</a> <a href="plugins.php?create">Create</a> '
    '<a href="plugins.php?newhook">New hook</a>Powered by Traq 2.3<br /></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/traq/index.php":
            return self._send(200, "<html><body>Powered by Traq 2.3</body></html>")
        if self.path == "/traq/admincp/plugins.php":
            if MODE == "vuln":
                return self._send(200, ADMIN)
            body = ADMIN if MODE == "redirect" else ""
            return self._send(302, body, [("Location", "login.php")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
