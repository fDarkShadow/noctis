#!/usr/bin/env python3
"""Fortinet FortiMail module/releasecontrol release XSS mock (CVE-2014-8617).

FORTIMAIL8617_MODE:
  vuln     /module/releasecontrol prints the raw release value
  patched  the release value is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FORTIMAIL8617_MODE", "patched")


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
        elif parts.path == "/module/releasecontrol":
            rel = params.get("release", "")
            if MODE != "vuln":
                rel = html.escape(rel)
            self._send(200, "<html><body><p>Message %s could not be released</p></body></html>" % rel)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
