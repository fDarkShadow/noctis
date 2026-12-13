#!/usr/bin/env python3
"""DokuWiki doku.php mock — CVE-2012-2129 (do=edit target parameter XSS).

DOKUWIKI_MODE:
  vuln     doku.php?do=edit&id=<page>&target=<x> prints target raw in the edit form
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value raw
DOKUWIKI_DIR: install folder, default "/dokuwiki"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DOKUWIKI_MODE", "patched")
DIR = os.environ.get("DOKUWIKI_DIR", "/dokuwiki")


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
        q = parse_qs(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(sum(q.values(), [])))
            return
        if parts.path != DIR + "/doku.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = q.get("target", [""])[0]
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, '<html><head><meta name="generator" content="DokuWiki"/></head><body>'
                        '<form><input type="hidden" name="target" value="%s"></form></body></html>' % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
