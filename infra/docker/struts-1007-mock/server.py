#!/usr/bin/env python3
"""Struts cookbook sample mock — CVE-2012-1007 (processSimple.do message XSS).

STRUTS_MODE:
  vuln     processSimple.do prints the message field unencoded
  patched  message is HTML-encoded
  echo     honeypot: every path prints every query/form value unencoded (no Struts text)
STRUTS_BASE: sample base path, default "/struts-cookbook" ("" = web root); other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("STRUTS_MODE", "patched")
BASE = os.environ.get("STRUTS_BASE", "/struts-cookbook")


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

    def _handle(self, params):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if path == BASE + "/welcome.do":
            return self._send(200, "<html><head><title>Struts Cookbook</title></head><body>"
                                   "<h1>Welcome</h1><a>Struts Cookbook</a></body></html>")
        if path == BASE + "/processSimple.do":
            msg = params.get("message", "")
            if MODE != "vuln":
                msg = html.escape(msg)
            return self._send(200, "<html><body><h2>Simple ActionForm Example</h2>"
                                   "<p>Message: %s</p></body></html>" % msg)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
