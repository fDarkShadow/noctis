#!/usr/bin/env python3
"""Saurus CMS date picker page (CVE-2025-50567). Modes: vuln (4.7.1), final (4.7.FINAL), patched (4.8.0)."""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SAURUS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = {"vuln": "4.7.1", "final": "4.7.FINAL"}.get(MODE, "4.8.0")
        if self.path.split("?")[0] == "/kalender.php":
            self._send(200, f'''<html><head><title>My site {version}</title>
<link rel="stylesheet" href="/styles/scms_general.css">
<script type="text/javascript" src="/js/datepicker.js"></script></head><body></body></html>''')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
