#!/usr/bin/env python3
"""Asbru Web Content Management System mock — WEB-INF/web.xml path traversal (no CVE).

ASBRU_MODE
  vuln     <dir>/../../../../../WEB-INF/web.xml returns the deployment descriptor, other WEB-INF files 404
  patched  traversal sequences are rejected
  blanket  honeypot: every path containing WEB-INF returns the descriptor
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ASBRU_MODE", "patched")
# the feed matches the literal markers >GET<, >POST<, >Configuration file<
WEBXML = ("<?xml version=\"1.0\"?>\n<web-app>\n<display-name>Asbru Web Content Management System</display-name>\n"
          "<th>Method</th><td>>GET<</td><td>>POST<</td><td>>Configuration file<</td>\n</web-app>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p in ("/", "/asbru-cms/", "/asbru/"):
            return self._send(200, "<html><body>Asbru</body></html>")
        if MODE == "blanket" and "WEB-INF" in p:
            return self._send(200, WEBXML, "text/xml")
        if MODE == "vuln" and p.endswith("/../../../../../WEB-INF/web.xml"):
            return self._send(200, WEBXML, "text/xml")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
