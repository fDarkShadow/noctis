#!/usr/bin/env python3
"""Joomla com_lyftenbloggie tag XSS mock (CVE-2010-4718).

LYFTEN4718_MODE:
  vuln     /index.php?option=com_lyftenbloggie prints the tag parameter unencoded
  patched  tag is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("LYFTEN4718_MODE", "patched")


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
        if parts.path != "/index.php" or params.get("option") != "com_lyftenbloggie":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        tag = params.get("tag", "")
        if MODE != "vuln":
            tag = html.escape(tag)
        self._send(200, "<html><body><h2>Entries tagged: %s</h2></body></html>" % tag)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
