#!/usr/bin/env python3
"""Tembria Server Monitor siteid XSS mock (CVE-2011-3684).

TEMBRIA_MODE:
  vuln     console pages print siteid unencoded
  patched  siteid is HTML-encoded
  login    vulnerable code but every page redirects to the login page (unauthenticated)
  echo     honeypot: every path prints every query value unencoded (no Tembria text)
TEMBRIA_PAGE: console page served (default /device-list.asp, so any loop pass can be exercised);
other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TEMBRIA_MODE", "patched")
PAGE = os.environ.get("TEMBRIA_PAGE", "/device-list.asp")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "login":
            self._send(302, "", [("Location", "/login.asp")])
            return
        site = params.get("siteid", "")
        if MODE != "vuln":
            site = html.escape(site)
        self._send(200, "<html><head><title>Tembria Server Monitor</title></head><body>"
                        '<input type="hidden" name="siteid" value="%s"></body></html>' % site)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
