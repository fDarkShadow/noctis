#!/usr/bin/env python3
"""Omnistar Document Manager index.php interface reflected XSS mock (no CVE).

OD_MODE
  vuln      /dm/index.php?interface=<x> prints <x> unescaped
  patched   the interface value is HTML-escaped
  catchall  every path echoes the whole request path unescaped (the other-script control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OD_MODE", "patched")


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
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "<html><h1>Document Management Software</h1><form action=\"%s\">Interface Name:</form></html>" % unquote(self.path))
        elif u.path == "/dm/index.php":
            val = parse_qs(u.query).get("interface", [""])[0]
            val = val if MODE == "vuln" else html.escape(val)
            self._send(200, "<html><h1>Document Management Software</h1><p>Interface Name:</p><input value=\"%s\"></html>" % val)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
