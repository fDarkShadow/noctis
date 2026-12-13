#!/usr/bin/env python3
"""Network Query Tool nqt.php portNum XSS mock (CVE-2004-1964).

NQT1964_MODE:
  vuln     <dir>/nqt.php prints portNum unencoded in the page
  patched  portNum is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Network Query Tool mention
NQT1964_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NQT1964_MODE", "patched")
DIR = os.environ.get("NQT1964_DIR", "").rstrip("/")
PAGE = ("<html><head><title>Network Query Tool</title></head><body><h2>Network Query Tool</h2>"
        "<p>Port: %s</p></body></html>")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>Network Query Tool %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/nqt.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("portNum", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
