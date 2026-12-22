#!/usr/bin/env python3
"""GeekyBot mock: plugin readme. MODE: vuln, patched, other."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GEEKYBOT_MODE", "patched")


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
        url = urlsplit(self.path)
        version = "1.2.1" if MODE == "patched" else "1.2.0"
        if url.path == "/wp-content/plugins/geeky-bot/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "GeekyBot"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
