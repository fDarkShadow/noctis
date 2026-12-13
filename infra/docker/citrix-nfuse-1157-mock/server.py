#!/usr/bin/env python3
"""Citrix NFuse login.asp NFuse_Message XSS mock (CVE-2003-1157).

CNF1157_MODE:
  vuln     <dir>/login.asp prints the NFuse_Message parameter unencoded
  patched  NFuse_Message is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no Citrix text)
CNF1157_DIR: NFuse folder, default "/citrix/nfuse/default"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CNF1157_MODE", "patched")
DIR = os.environ.get("CNF1157_DIR", "/citrix/nfuse/default")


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
        if parts.path == DIR + "/login.asp":
            scope = params.get("NFuse_Message", "")
            if MODE != "vuln":
                scope = html.escape(scope, quote=True)
            self._send(200, "<html><head><title>Citrix NFuse Logon</title></head><body>"
                            "<p class='error'>%s</p></body></html>" % scope)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
