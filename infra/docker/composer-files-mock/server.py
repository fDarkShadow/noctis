#!/usr/bin/env python3
"""Exposed Composer files mock (no CVE).

GET <dir>/composer.json | composer.lock | composer.json-dist | composer.json.dist   (dir: "", /.composer)

CMP_MODE
  vuln     the four files return Composer JSON (application/json for the manifest, octet-stream for the lock)
  patched  the files are denied (403)
  echo     honeypot: every path returns Composer JSON
  partial  200 HTML page without any Composer member (FP guard)
  html     Composer JSON served as text/html (not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CMP_MODE", "patched")
FILES = ("composer.json", "composer.lock", "composer.json-dist", "composer.json.dist")
MANIFEST = '{\n    "name": "acme/site",\n    "description": "Example site",\n    "require": {\n        "php": ">=7.4",\n        "monolog/monolog": "^2.0"\n    }\n}\n'
LOCK = '{\n    "_readme": ["This file locks the dependencies"],\n    "packages": [\n        {"name": "monolog/monolog", "version": "2.0.0"}\n    ]\n}\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, MANIFEST)
        d, _, name = path.rpartition("/")
        if d not in ("", "/.composer") or name not in FILES:
            return self._send(404, "Not found", "text/html")
        body = LOCK if name == "composer.lock" else MANIFEST
        ct = "application/octet-stream" if name == "composer.lock" else "application/json"
        if MODE == "vuln":
            return self._send(200, body, ct)
        if MODE == "html":
            return self._send(200, body, "text/html")
        if MODE == "partial":
            return self._send(200, "<html><body>Welcome</body></html>", "application/json")
        self._send(403, "Forbidden", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
