#!/usr/bin/env python3
"""Alcatel-Lucent OmniVista web interface mock.

OMNIVISTA_MODE
  vuln     / "/" has the title "Alcatel-Lucent OmniVista"; other paths 404
  vuln_login / "/" is a bare page, /login.html has the OmniVista title and OmniVistaApp
  patched  / serves an unrelated page
  echo     every path serves the OmniVista home page (the absent-page control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OMNIVISTA_MODE", "patched")
HOME = "<html><head><title>Alcatel-Lucent OmniVista 2500 NMS</title></head><body>Login</body></html>"
LOGIN = "<html><head><title>OmniVista</title></head><body><div id=\"OmniVistaApp\"></div></body></html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, HOME)
        if self.path == "/":
            if MODE == "vuln":
                return self._send(200, HOME)
            return self._send(200, "<html><body>Welcome</body></html>")
        if self.path == "/login.html" and MODE == "vuln_login":
            return self._send(200, LOGIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
