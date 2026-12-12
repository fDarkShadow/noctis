#!/usr/bin/env python3
"""VertrigoServ inc/extensions.php ext XSS mock (CVE-2012-5102).

VERTRIGO5102_MODE:
  vuln     /inc/extensions.php prints the ext parameter unencoded
  patched  ext is HTML-encoded
  echo     honeypot: start page present, extensions.php prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("VERTRIGO5102_MODE", "patched")
INDEX = "<html><head><title>VertrigoServ</title></head><body><h1>Welcome to VertrigoServ</h1></body></html>"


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
        if parts.path in ("/", "/index.php"):
            self._send(200, INDEX)
            return
        if parts.path != "/inc/extensions.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        ext = params.get("ext", "")
        if MODE != "vuln":
            ext = html.escape(ext)
        self._send(200, "<html><body><h2>Extension: %s</h2></body></html>" % ext)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
