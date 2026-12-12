#!/usr/bin/env python3
"""ping.asp page mock (no CVE).

PINGASP_MODE:
  vuln     /ping.asp answers 200, other paths 404
  patched  everything 404
  echo     honeypot: every .asp path answers 200
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

FORM = ("<html><body><h1>Ping</h1><form method=\"post\">Address: <input name=\"address\">"
        "<input type=\"submit\" value=\"Ping\"></form></body></html>")
MODE = os.environ.get("PINGASP_MODE", "patched")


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
        if MODE == "echo" and path.endswith(".asp"):
            return self._send(200, FORM)
        if MODE == "vuln" and path == "/ping.asp":
            return self._send(200, FORM)
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
