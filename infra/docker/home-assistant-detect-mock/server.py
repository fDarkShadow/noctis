#!/usr/bin/env python3
"""Home Assistant web interface detection mock (no CVE).

HASD_MODE
  vuln        / answers 200 with the title; /api/discovery_info carries the version
  onboarding  / answers 302 to /onboarding.html (200 with the title); /api/config 401
  patched     404 everywhere
  echo        every path returns the page (control must suppress it)
  partial     / answers 200 without the title
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HASD_MODE", "patched")
PAGE = "<!DOCTYPE html><html><head><title>Home Assistant</title></head><body><home-assistant></home-assistant></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln":
            if path == "/":
                return self._send(200, PAGE)
            if path == "/api/discovery_info":
                return self._send(200, '{"base_url": "http://ha.local:8123", "version": "2023.1.0"}')
        if MODE == "onboarding":
            if path == "/":
                return self._send(302, "", [("Location", "/onboarding.html")])
            if path == "/onboarding.html":
                return self._send(200, PAGE)
            if path == "/api/config":
                return self._send(401, "401: Unauthorized")
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
