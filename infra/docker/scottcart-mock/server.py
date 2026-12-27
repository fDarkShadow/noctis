#!/usr/bin/env python3
"""WordPress with the ScottCart AJAX action (CVE-2024-50492).

SCOTTCART_MODE: vuln (runs the function), subdir (same under /blog), patched (plugin absent: admin-ajax answers
400 "0"), echo (answers a version number whatever is asked).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SCOTTCART_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path = "/blog/wp-admin/admin-ajax.php" if MODE == "subdir" else "/wp-admin/admin-ajax.php"
        if self.path != path:
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "7.4.33")
        if MODE not in ("vuln", "subdir") or form.get("action") != ["scottcart_load_function"]:
            return self._send(400, "0")
        self._send(200, "7.4.33" if form.get("function") == ["phpversion"] else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
