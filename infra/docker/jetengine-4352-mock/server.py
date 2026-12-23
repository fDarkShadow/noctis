#!/usr/bin/env python3
"""Mock of a WordPress site using jet-engine (CVE-2026-4352). Modes: vuln (3.8.6.1), patched
(3.8.6.2), other (another plugin), libs (only a bundled library asset)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("JE4352_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/":
            return self._send(404, "Not found", "text/plain")
        v = "3.8.6.2" if MODE == "patched" else "3.8.6.1"
        slug = "jet-engine-addon" if MODE == "other" else "jet-engine"
        asset = "lib/swiper/swiper.min.js?ver=3.0.0" if MODE == "libs" else f"js/frontend.js?ver={v}"
        self._send(200, f'<html><head><script src="/wp-content/plugins/{slug}/assets/{asset}"></script></head><body></body></html>', "text/html")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
