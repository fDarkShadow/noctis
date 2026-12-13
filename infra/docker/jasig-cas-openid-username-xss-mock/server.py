#!/usr/bin/env python3
"""Jasig CAS openid path XSS mock.

CAS_MODE:
  vuln     /cas/login is the CAS login page; /cas/openid/<path> echoes the decoded path unencoded
  patched  the path is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CAS_MODE", "patched")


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
        if self.path == "/cas/login":
            return self._send(200, "<html><title>CAS - Central Authentication Service</title></html>")
        if self.path.startswith("/cas/openid/"):
            val = unquote(self.path)
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(404, "<p>No such openid: %s</p>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
