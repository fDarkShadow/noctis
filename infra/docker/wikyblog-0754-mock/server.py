#!/usr/bin/env python3
"""Mock for WikyBlog <= 1.7.3rc2 Special/Main/Templates which XSS (CVE-2010-0754).

Modes (WIKY_MODE):
  vuln     which written back raw.
  echo     reflector: raw on Templates AND every other path also echoes the query (TN: witness).
  patched  which HTML-encoded.
WIKY_DIR (default /wikyblog): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WIKY_MODE", "patched")
BASE = os.environ.get("WIKY_DIR", "/wikyblog").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        page = "<html><head><title>WikyBlog</title></head><body><h1>WikyBlog</h1>%s</body></html>"
        if u.path == BASE + "/index.php":
            self._send(200, page % "Welcome")
        elif u.path == BASE + "/index.php/Special/Main/Templates":
            w = q.get("which", [""])[0]
            shown = w if MODE in ("vuln", "echo") else html.escape(w)
            self._send(200, page % f"<p>Copy template {shown}</p>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
