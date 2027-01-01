#!/usr/bin/env python3
"""PrivateBin mock for CVE-2025-64714 (template cookie). PB_MODE: vuln (2.0.2, switching on), patched (2.0.3),
off (2.0.2, switching off), blank (answers any template cookie with an empty page), other (not PrivateBin)."""
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PB_MODE", "patched")
VERSION = "2.0.3" if MODE == "patched" else "2.0.2"
PAGE = (f'<!DOCTYPE html><html><head><title>PrivateBin</title>'
        f'<script src="js/privatebin.js?{VERSION}"></script></head><body>PrivateBin</body></html>').encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != "/":
            self._send(404, b"Not found")
            return
        if MODE == "other":
            self._send(200, b"<html><title>Home</title></html>")
            return
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("template")
        template = cookie.value if cookie else ""
        if MODE == "vuln" and template == "../vendor/composer/autoload_classmap":
            self._send(200, b"")
        elif MODE == "blank" and template:
            self._send(200, b"")
        else:
            self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
