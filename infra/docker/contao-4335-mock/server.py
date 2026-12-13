#!/usr/bin/env python3
"""Contao CMS query string reflected XSS mock (CVE-2011-4335).

CONTAO_MODE:
  vuln     <dir>/index.php/teachers.html prints the raw query string inside the page
  patched  the query string is HTML-encoded
  echo     honeypot without the Contao footer: every path prints the raw query string
CONTAO_DIR: install folder, default "/contao"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CONTAO_MODE", "patched")
DIR = os.environ.get("CONTAO_DIR", "/contao")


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
        query = unquote(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % query)
            return
        if parts.path != DIR + "/index.php/teachers.html":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE != "vuln":
            query = html.escape(query)
        self._send(200, '<html><body><a href="teachers.html?%s">Teachers</a>'
                        "<p>This website is powered by Contao Open Source CMS</p></body></html>" % query)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
