#!/usr/bin/env python3
"""IkiWiki information page mock (no CVE).

GET /ikiwiki/ (or /cgi-bin/ikiwiki/ in cgi mode)

IKIWIKI_MODE
  vuln     /ikiwiki/ serves the "powered by ikiwiki" page
  cgi      /cgi-bin/ikiwiki/ serves the page
  patched  not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the sentence (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("IKIWIKI_MODE", "patched")
PAGE = (
    "<html><head><title>ikiwiki</title></head><body>"
    '<p>This wiki is powered by <a href="http://ikiwiki.info/">ikiwiki</a>.</p>'
    "<p>(Currently running version 3.20200202.3.)</p></body></html>"
)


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/ikiwiki/":
            return self._send(200, PAGE)
        if MODE == "cgi" and path == "/cgi-bin/ikiwiki/":
            return self._send(200, PAGE)
        if MODE == "partial" and path == "/ikiwiki/":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
