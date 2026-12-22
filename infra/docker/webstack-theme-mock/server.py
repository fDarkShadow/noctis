#!/usr/bin/env python3
"""WebStack theme 1.2024: vuln registers img_upload; patched is a later release without it; no-handler: affected style.css, action absent."""
import os, time, re
from urllib.parse import unquote_plus, urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WEBSTACK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == "/wp-content/themes/WebStack/style.css":
            v = "1.2026" if MODE == "patched" else "1.2024"
            self._send(200, f"/*\nTheme Name:WebStack\nVersion:{v}\n*/\n", "text/css")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "vuln" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and data == b"action=img_upload":
            self._send(200, "0")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
