#!/usr/bin/env python3
"""Zikula login returnpage XSS mock (CVE-2013-6168).

ZIKULA6168_MODE:
  vuln     <dir>/index.php prints returnpage unencoded in a hidden form field
  patched  returnpage is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Zikula mention
ZIKULA6168_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZIKULA6168_MODE", "patched")
DIR = os.environ.get("ZIKULA6168_DIR", "").rstrip("/")
LOGIN = ("<html><head><title>Zikula - Log in</title></head><body><div>Powered by Zikula</div>"
         '<form><input name="returnpage" type="hidden" value="%s"></form></body></html>')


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
            self._send(200, "<html><body>Zikula %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("returnpage", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, LOGIN % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
