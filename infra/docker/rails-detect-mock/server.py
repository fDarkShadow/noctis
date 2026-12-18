#!/usr/bin/env python3
"""Ruby on Rails development-mode pages mock (no CVE).

RAILSDET_MODE
  vuln     /rails/info/properties, /rails/info/routes and the exception page carry the Rails markers
  patched  production-style 404 on everything
  partial  200 pages on every path without the markers (FP guard)
  excpage  only unknown paths render the exception page (properties/routes closed)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("RAILSDET_MODE", "patched")
PROPS = "<html><body><table><tr><td>Ruby version</td><td>3.2.2</td></tr></table><table><tr><td class=\"name\">Rails version</td><td class=\"value\">7.0.4</td></tr></table></body></html>"
ROUTES = "<html><head><title>Routes</title></head><body>routes</body></html>"
EXC = "<html><head><title>Action Controller: Exception caught</title></head><body>Routing Error</body></html>"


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
        path = urlsplit(self.path).path.rstrip("/")
        if MODE == "partial":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if MODE == "vuln" and path == "/rails/info/properties":
            return self._send(200, PROPS)
        if MODE == "vuln" and path == "/rails/info/routes":
            return self._send(200, ROUTES)
        if MODE in ("vuln", "excpage"):
            return self._send(404, EXC)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
