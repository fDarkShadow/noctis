#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFORO4203_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/wpforo/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
            version = "2.4.9" if MODE == "patched" else "2.4.8"
            return self._send(200, "\ufeff=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
