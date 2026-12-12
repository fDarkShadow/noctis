#!/usr/bin/env python3
"""Sitecore login xmlcontrol XSS mock (CVE-2014-100004).

SITECORE100004_MODE:
  vuln     the login page prints xmlcontrol unencoded into the body tag
  patched  only a known control name is accepted; anything else is ignored
  encoded  the value is HTML-encoded and shown as text (still contains the value, but no live tag)
  echo     honeypot: prints every query value unencoded
SITECORE100004_DIR: install path, default ""; other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SITECORE100004_MODE", "patched")
DIR = os.environ.get("SITECORE100004_DIR", "")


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
        if parts.path != DIR + "/login":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>Login %s</body></html>" % " ".join(params.values()))
            return
        val = params.get("xmlcontrol", "")
        if MODE == "encoded":
            self._send(200, "<html><head><title>Sitecore Login</title></head><body><p>Unknown control %s</p></body></html>" % html.escape(val))
            return
        if MODE == "patched":
            val = val if val in ("body", "login") else "body"
        self._send(200, "<html><head><title>Sitecore Login</title></head><%s><form>Login</form></body></html>" % (val or "body"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
