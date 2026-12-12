#!/usr/bin/env python3
"""Greenbone GSA 404 page XSS mock (CVE-2019-25047).

GOS_MODE:
  vuln     unknown URL -> 404 page printing the decoded path raw
  patched  the decoded path is HTML-encoded
  echo     honeypot: decodes the path repeatedly and prints it raw (also 404)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("GOS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        p = unquote(self.path)
        if MODE == "echo":
            while unquote(p) != p:
                p = unquote(p)
        if MODE == "patched":
            p = html.escape(p)
        body = ("<html><body><h1>Not found</h1><p>The requested URL %s is not available</p></body></html>" % p).encode("latin-1", "replace")
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
