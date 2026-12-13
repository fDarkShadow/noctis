#!/usr/bin/env python3
"""HAM3D Shop Engine rating.php ID parameter XSS mock (CVE-2014-4302).

HAM4302_MODE:
  vuln     <dir>/index.php shows the HAM3D marks; <dir>/rating/rating.php prints the ID parameter unencoded
  patched  ID is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no HAM3D marks)
HAM4302_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HAM4302_MODE", "patched")
DIR = os.environ.get("HAM4302_DIR", "")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path == DIR + "/index.php":
            self._send(200, "<html><head><title>HAM3D.net Shop Engine</title></head><body>"
                            '<a href="http://ham3d.net">HAM3D.net</a></body></html>')
            return
        if parts.path == DIR + "/rating/rating.php":
            value = params.get("ID", "")
            if MODE != "vuln":
                value = html.escape(value)
            self._send(200, "<html><head><title>Rating Bars</title></head><body>"
                            "<h1>Rating Bars</h1><input name=\"ID\" value=\"%s\"></body></html>" % value)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
