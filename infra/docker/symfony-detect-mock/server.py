#!/usr/bin/env python3
"""Symfony detection mock (no CVE).

GET /  and  GET /_profiler/latest

SYMFONY_DETECT_MODE
  vuln     / answers 404 with the "Welcome to Symfony 5.4.2" heading
  docs     / answers 200 with the ">Symfony</span> Docs" link only
  profiler / has no Symfony page, /_profiler/latest answers 200 "Symfony Profiler"
  patched  404 everywhere
  echo     every path returns the Symfony Profiler page (control must suppress the profiler branch)
  partial  200 pages mentioning Symfony in plain text only (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SYMFONY_DETECT_MODE", "patched")
WELCOME = '<html><body><h1><span>Welcome to</span> Symfony <span class="version">5.4.2</span></h1></body></html>'
DOCS = '<html><body><a href="https://symfony.com/doc"><span>Symfony</span> Docs</a></body></html>'
PROFILER = '<html><head><title>Symfony Profiler</title></head><body>Profiler</body></html>'
PARTIAL = '<html><head><title>Blog</title></head><body>We like Symfony.</body></html>'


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
        if MODE == "echo":
            return self._send(200, PROFILER)
        if path == "/":
            if MODE == "vuln":
                return self._send(404, WELCOME)
            if MODE == "docs":
                return self._send(200, DOCS)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        if path == "/_profiler/latest":
            if MODE == "profiler":
                return self._send(200, PROFILER)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
