#!/usr/bin/env python3
"""BEA WebLogic .js%70 JSP source disclosure mock.

WLJS70_MODE:
  vuln     /index.js%70 returns the JSP source as plain text, other paths 404
  patched  /index.js%70 is not served (404)
  echo     honeypot: every path returns a page holding "<%="
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WLJS70_MODE", "patched")
SRC = b"<html><body>Now: <%= new java.util.Date() %></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, SRC)
        if MODE == "vuln" and path == "/index.js%70":
            return self._send(200, SRC)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
