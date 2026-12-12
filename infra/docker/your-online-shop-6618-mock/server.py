#!/usr/bin/env python3
"""Your Online Shop products_id XSS mock (CVE-2014-6618).

YOS6618_MODE:
  vuln     the product view prints products_id unencoded in an attribute
  patched  products_id is HTML-encoded
  echo     honeypot: prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("YOS6618_MODE", "patched")
HEAD = '<html><head><title>Your online shop</title></head><body><h1>Your online shop</h1>'
FOOT = '<a href="http://www.tecnibur.com/youronlineshop/">Your online shop</a>'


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
        if parts.path == "/index.php":
            self._send(200, HEAD + "Home" + FOOT + "</body></html>")
        elif parts.path == "/" and params.get("seccion") == "ver_prod":
            if MODE == "echo":
                self._send(200, HEAD + "nameLargeProdtest " + " ".join(params.values()) + FOOT + "</body></html>")
                return
            pid = params.get("products_id", "")
            if MODE != "vuln":
                pid = html.escape(pid)
            self._send(200, HEAD + '<span id="nameLargeProd%s" class="nameLargeProd%s">Product</span>' % (pid, pid) + FOOT + "</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
