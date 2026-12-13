#!/usr/bin/env python3
"""Seo Panel default_news cookie XSS mock (CVE-2010-4331).

SEO4331_MODE:
  vuln     /seopanel/index.php?sec=news prints the default_news cookie unencoded
  patched  cookie is HTML-encoded
  echo     honeypot: /seopanel/ pages print every cookie value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("SEO4331_MODE", "patched")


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
        if parts.path not in ("/seopanel/", "/seopanel/index.php"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        raw = self.headers.get("Cookie", "")
        cookies = {k: m.value for k, m in SimpleCookie(raw).items()} if raw else {}
        if MODE == "echo":
            self._send(200, "<html><head><title>Seo Panel</title></head><body>%s</body></html>" % " ".join(cookies.values()))
            return
        if parts.path == "/seopanel/index.php" and params.get("sec") == "news":
            v = cookies.get("default_news", "")
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><head><title>Seo Panel</title></head><body><div class=\"news\">%s</div></body></html>" % v)
            return
        self._send(200, "<html><head><title>Seo Panel :: Home</title></head><body>Welcome</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
