#!/usr/bin/env python3
"""IIS overlong .idc error page reflection mock.

IDC_MODE
  vuln     paths ending .idc longer than 300 chars are echoed unescaped in a 200 page; others 404
  patched  the path is escaped
  echo     every path is echoed unescaped (the short-name control must catch it)
"""
import os, html
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IDC_MODE", "patched")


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
        p = unquote(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>Error in " + p + "</body></html>")
        if p.endswith(".idc") and len(p) > 300:
            shown = p if MODE == "vuln" else html.escape(p)
            return self._send(200, "<html><body>Error in " + shown + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
