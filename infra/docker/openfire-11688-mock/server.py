#!/usr/bin/env python3
"""Openfire admin console login.jsp url parameter XSS mock (CVE-2018-11688).

OPENFIRE11688_MODE:
  vuln     GET /login.jsp prints the url parameter unencoded in the hidden url field
  patched  the url parameter is HTML-escaped
  echo     honeypot: every path prints every query value unencoded (no Openfire page)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENFIRE11688_MODE", "patched")
PAGE = ('<html><head><title>Openfire Admin Console</title></head><body>'
        '<form action="login.jsp" method="post"><input type="hidden" name="login" value="true">'
        '<input type="hidden" name="url" value="%s"><input type="text" name="username"></form>'
        '</body></html>')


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
        if parts.path == "/login.jsp":
            url = params.get("url", "")
            if MODE != "vuln":
                url = html.escape(url)
            self._send(200, PAGE % url)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
