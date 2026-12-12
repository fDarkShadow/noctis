#!/usr/bin/env python3
"""WikkaWiki page name XSS mock (CVE-2013-5586).

WIKKA5586_MODE:
  vuln     <dir>/<page> writes the page name raw into a link attribute; HomePage renders normally
  patched  the page name is HTML-encoded
  echo     honeypot: every path prints itself unencoded (no WikkaWiki credit)
WIKKA5586_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("WIKKA5586_MODE", "patched")
DIR = os.environ.get("WIKKA5586_DIR", "").rstrip("/")
PAGE = ("<html><head><title>WikkaWiki: %s</title></head><body><a class='edit' href='%s/%s/edit'>Edit</a>"
        "<div id='footer'><a href='http://wikkawiki.org/'>Powered by WikkaWiki</a></div></body></html>")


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
        raw = unquote(self.path.split("?")[0])
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % raw)
            return
        if not raw.startswith(DIR + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        name = raw[len(DIR) + 1:]
        if MODE != "vuln":
            name = html.escape(name)
        self._send(200, PAGE % ("Page", DIR, name))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
