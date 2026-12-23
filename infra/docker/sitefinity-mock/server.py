#!/usr/bin/env python3
"""Sitefinity home page. MODE: vuln (15.4.8625), patched (15.4.8630), other (another CMS)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SITEFINITY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path != "/":
            self._send(404, "Not found", "text/plain")
            return
        gen = {"vuln": "Sitefinity 15.4.8625.0 DX", "patched": "Sitefinity 15.4.8630.0 DX"}.get(MODE, "Otherfinity 15.4.8625.0")
        self._send(200, '<html><head><meta name="Generator" content="%s" /></head><body>Home</body></html>' % gen, "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
