#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ICS_104935_MODE", "patched")

# Modes: vuln, patched, echo (every page, header or not, looks like the upload form).
WELCOME = ('<html><head><title>Ivanti Connect Secure</title></head><body>'
           '<form action="/dana-na/auth/url_default/login.cgi">Sign In</form></body></html>')
UPLOAD = ('<html><head><title>Ivanti Connect Secure - upload file</title></head><body>'
          'upload file <!-- Browse buttons --><input type="file" name="file1"></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, UPLOAD + WELCOME)
        elif self.path.startswith("/dana-na/auth/url_default/welcome.cgi"):
            bypass = self.headers.get("X-DSCGI-PATH", "").endswith("/wu.cgi")
            self._send(200, UPLOAD if MODE == "vuln" and bypass else WELCOME)
        else:
            self._send(404, "Not found")

    def do_POST(self): self._send(405, "Method not allowed")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
