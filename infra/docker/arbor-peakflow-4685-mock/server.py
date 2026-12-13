#!/usr/bin/env python3
"""Arbor Networks Peakflow SP /index reflected XSS mock (CVE-2012-4685).

PEAKFLOW_MODE:
  vuln     /index/<path> prints the raw path inside the login page
  patched  the path is HTML-encoded
  echo     honeypot without the Peakflow title: every path prints the raw request path
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PEAKFLOW_MODE", "patched")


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
        path = unquote(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % path)
            return
        if path != "/index" and not path.startswith("/index/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        shown = path if MODE == "vuln" else html.escape(path)
        self._send(200, "<html><head><title>Peakflow SP</title></head><body>"
                        '<form action="%s"><h2>Welcome to Arbor Networks Peakflow SP</h2></form>'
                        "</body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
