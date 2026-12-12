#!/usr/bin/env python3
"""MediaWiki profileinfo.php filter XSS mock (CVE-2010-2788).

MEDIAWIKI2788_MODE:
  vuln     <dir>/profileinfo.php prints filter unencoded in a form field
  patched  filter is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a MediaWiki mention
MEDIAWIKI2788_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDIAWIKI2788_MODE", "patched")
DIR = os.environ.get("MEDIAWIKI2788_DIR", "").rstrip("/")
PAGE = ("<html><head><title>Profiling data</title></head><body><div>MediaWiki profiling</div>"
        '<form action="profileinfo.php"><input name="filter" type="text" value="%s"></form></body></html>')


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
            self._send(200, "<html><body>MediaWiki %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/profileinfo.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("filter", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, PAGE % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
