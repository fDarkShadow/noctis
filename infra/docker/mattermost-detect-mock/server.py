#!/usr/bin/env python3
"""Mattermost server detected mock (no CVE).

MMDET_MODE
  vuln     / serves the Mattermost page; /api/v4/config/client?format=old discloses BuildNumber
  vuln2    /mattermost/ serves the page; version only through the v3 initial_load fallback
  vuln3    / serves the "To use Mattermost, please enable JavaScript." variant
  patched  generic page, no Mattermost
  partial  title "Mattermost" without the application-name tag (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MMDET_MODE", "patched")
PAGE = "<html><head><title>Mattermost</title><meta name=application-name content=Mattermost></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln":
            if path == "/":
                return self._send(200, PAGE)
            if path == "/api/v4/config/client":
                return self._send(200, '{"AboutLink":"x","BuildNumber":"9.5.1","BuildDate":"x"}')
        if MODE == "vuln2":
            if path == "/mattermost/":
                return self._send(200, PAGE)
            if path == "/mattermost/api/v3/users/initial_load":
                return self._send(200, '{"client_cfg":{"AboutLink":"x","BuildNumber":"3.10.0","BuildDate":"x"}}')
        if MODE == "vuln3" and path == "/":
            return self._send(200, "<html><body><noscript>To use Mattermost, please enable JavaScript.</noscript></body></html>")
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Mattermost</title></head></html>")
        if MODE == "patched" and path == "/":
            return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
