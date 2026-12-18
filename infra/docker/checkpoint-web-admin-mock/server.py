#!/usr/bin/env python3
"""Check Point firewall web administration login page mock.

CPWA_MODE
  vuln     / serves the administration login form (ConfigToolPassword field); other paths 404
  patched  / serves an unrelated page
  echo     every path serves the login form (the absent-page control must catch it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CPWA_MODE", "patched")
FORM = ('<html><body><h1>Firewall administration</h1><form method="post" action="/cgi-bin/login">'
        '<input type="password" name="ConfigToolPassword"></form></body></html>')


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
            return self._send(200, FORM)
        if self.path == "/":
            return self._send(200, FORM if MODE == "vuln" else "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
