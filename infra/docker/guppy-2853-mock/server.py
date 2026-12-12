#!/usr/bin/env python3
"""GuppY printfaq.php pg parameter XSS mock (CVE-2005-2853).

GP2853_MODE:
  vuln     POST <dir>/printfaq.php prints the pg parameter unencoded
  patched  pg is HTML-escaped
  echo     honeypot: every path prints every query and body value unencoded (no GuppY title)
GP2853_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GP2853_MODE", "patched")
DIR = os.environ.get("GP2853_DIR", "").rstrip("/")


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

    def _handle(self, post):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if post:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
            params.update(dict(parse_qsl(raw, keep_blank_values=True)))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path == DIR + "/printfaq.php":
            pg = params.get("pg", "")
            if MODE != "vuln":
                pg = html.escape(pg, quote=True)
            self._send(200, "<html><head><title>GuppY - FAQ</title></head><body>"
                            "<h1>FAQ %s</h1></body></html>" % pg)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle(False)

    def do_POST(self):
        self._handle(True)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
