#!/usr/bin/env python3
"""Keycloak web interface detection mock (no CVE).

KEYCLOAK_MODE
  vuln     /auth/ serves the welcome page, admin console carries the versioned resource path
  root     Quarkus layout: the welcome page is served at / only
  patched  not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page with a single marker only (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KEYCLOAK_MODE", "patched")
PAGE = ('<html><head><title>Welcome to Keycloak</title></head><body>'
        '<h1>Welcome to <strong>Keycloak</strong></h1><a href="/auth/admin/">Administration Console</a>'
        '</body></html>')
CONSOLE = '<html><script src="/auth/resources/21.1.2/admin/keycloak/js/app.js"></script></html>'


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
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/auth/":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/auth/admin/master/console/":
            return self._send(200, CONSOLE)
        if MODE == "root" and path == "/":
            return self._send(200, PAGE)
        if MODE == "partial" and path in ("/", "/auth/"):
            return self._send(200, "<html><head><title>Welcome to Keycloak</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
