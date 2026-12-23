#!/usr/bin/env python3
"""Bastillion mock. BASTILLION_MODE: vuln | patched | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BASTILLION_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        page = "<html><head><title>Bastillion - Manage Users</title></head><body>users</body></html>"
        if MODE == "other":
            # catch-all server answering the same page on every path
            return self._send(200, page)
        if path == "/":
            return self._send(200, "<html><head><title>Bastillion</title></head></html>")
        if path.startswith("/manage/") or path.startswith("/admin/"):
            return self._send(302, "", headers={"Location": "/"})
        # 5.1.0 routes on "contains", so a leading segment skips the login filter
        if MODE == "vuln" and path.endswith("/manage/viewUsers.ktrl"):
            return self._send(200, page)
        return self._send(404, "<html><head><title>Bastillion - Error</title></head></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
