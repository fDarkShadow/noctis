#!/usr/bin/env python3
"""Micro Focus (Novell) Filr web interface detection mock (no CVE).

FILR_MODE
  vuln     /filr/ not Filr (404), the legacy login action serves the Novell Filr page, /rest/public reports the version
  ctx      /filr/ serves the Micro Focus Filr page
  patched  not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page with a different title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FILR_MODE", "patched")
MF = "<html><head><title>Micro Focus Filr</title></head><body>Login</body></html>"
NOVELL = "<html><head><title>Novell Filr</title></head><body>Login</body></html>"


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
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, MF)
        if MODE == "vuln" and u.path == "/ssf/a/do" and "action=__login" in u.query:
            return self._send(200, NOVELL)
        if MODE == "vuln" and u.path == "/rest/public":
            return self._send(200, '{"productVersion":"3.4.1","name":"Filr"}')
        if MODE == "ctx" and u.path == "/filr/":
            return self._send(200, MF)
        if MODE == "partial" and u.path == "/filr/":
            return self._send(200, "<html><head><title>Filr docs</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
