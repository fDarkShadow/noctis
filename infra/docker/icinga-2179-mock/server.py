#!/usr/bin/env python3
"""Icinga config.cgi expand parameter XSS mock (CVE-2011-2179).

ICINGA_MODE:
  vuln     <dir>/cgi-bin/config.cgi?type=command prints the expand parameter raw
  patched  expand is HTML-encoded
  echo     honeypot: every path prints the URL-decoded query string
ICINGA_DIR: install folder, default "/icinga"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ICINGA_MODE", "patched")
DIR = os.environ.get("ICINGA_DIR", "/icinga")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if parts.path != DIR + "/cgi-bin/config.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(parts.query)
        expand = q.get("expand", [""])[0]
        if MODE != "vuln":
            expand = html.escape(expand)
        self._send(200, "<html><body><h1>Configuration</h1><p>Command expand: %s</p></body></html>" % expand)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
