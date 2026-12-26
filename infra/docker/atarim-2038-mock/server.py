#!/usr/bin/env python3
"""Atarim hardcoded API key mock (CVE-2024-2038).

AT2038_MODE: vuln, patched (3.30 refuses the signature), other (another plugin), catchall
(every path answers "[]" without the signature header), blocked (admin-ajax refused, old readme),
refused (signature refused, old readme),
inactive (plugin files present, plugin disabled).
"""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AT2038_MODE", "patched")
KEY = b"5x5akluwxudiz0o"
README = "=== Visual Website Collaboration - Atarim ===\nContributors: vendor\nStable tag: {}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self.send(200, "[]")
        if MODE == "other":
            if url.path == "/wp-content/plugins/atarim-visual-collaboration/readme.txt":
                return self.send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n")
            return self.send(404, "Not found")
        if url.path == "/wp-admin/admin-ajax.php" and parse_qs(url.query).get("action") == ["wpf_website_task_comments"]:
            if MODE == "inactive":
                return self.send(400, "0")
            if MODE == "blocked":
                return self.send(403, "Forbidden")
            ref = self.headers.get("Request-Reference", "")
            good = hmac.new(KEY, ref.encode(), hashlib.sha256).hexdigest()
            if MODE == "vuln" and self.headers.get("Request-Signature") == good:
                return self.send(200, "[]", {"response-signature": hashlib.sha256(b"mock").hexdigest()})
            return self.send(200, "invalid request")
        if url.path == "/wp-content/plugins/atarim-visual-collaboration/readme.txt":
            return self.send(200, README.format("3.30" if MODE == "patched" else "3.22.6"))
        self.send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
