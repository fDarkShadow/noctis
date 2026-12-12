#!/usr/bin/env python3
"""phpAdsNew adframe.php refresh XSS mock (CVE-2005-0791).

PHPADS0791_MODE:
  vuln     <dir>/adframe.php prints the refresh parameter in a meta tag with only quotes escaped
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value unencoded and the ad frame text (the witness must suppress it)
PHPADS0791_DIR: install folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPADS0791_MODE", "patched")
DIR = os.environ.get("PHPADS0791_DIR", "")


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
            self._send(200, "<html><body>Advertisement %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/adframe.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        refresh = params.get("refresh", "")
        if MODE == "vuln":
            refresh = refresh.replace("'", "\\'")
        else:
            refresh = html.escape(refresh)
        self._send(200, "<html><head><meta http-equiv='refresh' content='%s'></head><body>Advertisement<script>phpads_adjustframe()</script></body></html>" % refresh)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
