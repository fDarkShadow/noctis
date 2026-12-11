#!/usr/bin/env python3
"""Drupal AES module (CVE-2011-0899) mock: /login_edit_dump.txt debug dump.

Modes (DRUPAL0899_MODE): vuln | patched | catchall (every path 200 text/plain, TN).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DRUPAL0899_MODE", "patched")
DUMP = "Array\n(\n    [name] => admin\n    [form_id] => user_login\n)\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            self._send(200, "generic text page\n", "text/plain")
        elif MODE == "vuln" and path == "/login_edit_dump.txt":
            self._send(200, DUMP, "text/plain")
        else:
            self._send(404, "<html>Page not found</html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
