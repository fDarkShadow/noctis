#!/usr/bin/env python3
"""ManageEngine ADManager Plus web interface detected mock (no CVE).

MEADMP_MODE
  vuln     the login page carries the markers
  patched  nothing answers (404)
  echo     every path answers with the About page (honeypot; the control must suppress it)
  partial  200 page with the title only, without the hidden input and message marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MEADMP_MODE", "patched")
PAGE = ("<html><head><title>ManageEngine - ADManager Plus</title></head><body>"
        '<input type="hidden" name="AUTHRULE_NAME" value="ADAuthenticator">'
        "<span>admp.login.browserinfo.message</span></body></html>")
PARTIAL = "<html><head><title>ManageEngine - ADManager Plus</title></head><body>Welcome</body></html>"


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
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
