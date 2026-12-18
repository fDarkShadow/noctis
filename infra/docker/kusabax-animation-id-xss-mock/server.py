#!/usr/bin/env python3
"""Kusaba X animation.php id mock (no CVE).

GET <dir>/animation.php?id=<v>   id printed into the page

KBX_MODE:
  vuln     id is printed unencoded
  patched  id is HTML-escaped
  echo     honeypot: every path prints every query value unencoded 
KBX_DIR: application folder, default "" (web root); the root page is the product frameset; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KBX_MODE", "patched")
DIR = os.environ.get("KBX_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path == DIR + "/":
            return self._send(200, "<html><body><frameset><frame src=\"menu.php\"><frame src=\"news.php\"></frameset></body></html>")
        if u.path != DIR + "/animation.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        cb = params.get("id", "")
        if MODE != "vuln":
            cb = html.escape(cb)
        self._send(200, "<html><body><title>View Animation</title><h2>Animation</h2><p>%s</p></body></html>" % cb)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
