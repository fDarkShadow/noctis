#!/usr/bin/env python3
"""Sophos UTM blocked-request page URL XSS mock (no CVE).

SUT_MODE
  vuln      a path holding a script element gets the blocked-request page with the URL unescaped; other paths 404
  patched   the blocked-request page HTML-escapes the URL
  catchall  every request gets the blocked-request page with the URL unescaped (the plain-path control must reject it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SUT_MODE", "patched")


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

    def _blocked(self, url):
        shown = url if MODE != "patched" else html.escape(url)
        return "<html><head><title>Request blocked</title></head><body>URL: " + shown + "</body></html>"

    def do_GET(self):
        url = unquote(self.path)
        if MODE == "catchall" or "<script>" in url:
            return self._send(200, self._blocked(url))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
