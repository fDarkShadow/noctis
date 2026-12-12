#!/usr/bin/env python3
"""alya.cgi backdoor mock (no CVE).

ALYA_MODE:
  vuln     /cgi-bin/alya.cgi answers 200, other paths 404
  patched  everything 404
  echo     honeypot: every .cgi path answers 200
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ALYA_MODE", "patched")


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
        if MODE == "echo" and path.endswith(".cgi"):
            return self._send(200, "<html><body>ok</body></html>")
        if MODE == "vuln" and path == "/cgi-bin/alya.cgi":
            return self._send(200, "<html><body>alya</body></html>")
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
