#!/usr/bin/env python3
"""dialup_admin (FreeRADIUS) detection mock (no CVE).

DIALUP_ADMIN_MODE
  vuln     /dialup/ (index title) and /dialup_admin/content.html (sentence) carry the markers
  vuln_content  only /dialup_admin/content.html carries the sentence
  patched  nothing served (404)
  echo     every path returns the index page (control must suppress it)
  partial  200 pages without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DIALUP_ADMIN_MODE", "patched")
INDEX = "<html><head><title>FreeRADIUS dialup administration</title></head><body>login</body></html>"
CONTENT = "<html><body><b>A web based administration interface for the freeradius radius server</b></body></html>"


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
            return self._send(200, INDEX)
        if MODE in ("vuln", "vuln_content"):
            if MODE == "vuln" and path == "/dialup/":
                return self._send(200, INDEX)
            if path == "/dialup_admin/content.html":
                return self._send(200, CONTENT)
        if MODE == "partial" and path in ("/", "/dialup/", "/dialup/content.html"):
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
