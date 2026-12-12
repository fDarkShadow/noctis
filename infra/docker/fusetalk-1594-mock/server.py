#!/usr/bin/env python3
"""FuseTalk forum tombstone.cfm ProfileID XSS mock (CVE-2004-1594).

FT1594_MODE:
  vuln     <dir>/tombstone.cfm prints the ProfileID parameter unencoded
  patched  ProfileID is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no FuseTalk text)
FT1594_DIR: forum folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FT1594_MODE", "patched")
DIR = os.environ.get("FT1594_DIR", "")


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
        if parts.path == DIR + "/tombstone.cfm":
            scope = params.get("ProfileID", "")
            if MODE != "vuln":
                scope = html.escape(scope, quote=True)
            self._send(200, "<html><head><title>Profile</title></head><body>"
                            "<p>Profile %s</p><hr>Powered by FuseTalk Inc.</body></html>" % scope)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
