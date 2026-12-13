#!/usr/bin/env python3
"""Mailspect Control Panel login.cgi "login" reflected XSS mock (no CVE).

MAILSPECT_MODE
  vuln      the login value is printed raw inside the form input
  patched   the login value is HTML-encoded
  echo      catch-all: every path prints the login value raw and carries the page title
Only /login.cgi answers in vuln/patched (other paths 404).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MAILSPECT_MODE", "patched")


def page(login):
    return ('<html><head><title>Login to Mailspect Control Panel</title></head><body>'
            '<form action="/login.cgi"><input name="login" value="%s"></form></body></html>' % login)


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
        u = urlsplit(self.path)
        login = parse_qs(u.query, keep_blank_values=True).get("login", [""])[0]
        if MODE == "echo":
            return self._send(200, page(login))
        if u.path == "/login.cgi":
            return self._send(200, page(login if MODE == "vuln" else html.escape(login, quote=True)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
