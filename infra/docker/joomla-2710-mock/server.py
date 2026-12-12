#!/usr/bin/env python3
"""Joomla! com_search searchword XSS mock (CVE-2011-2710).

JOOMLA2710_MODE:
  vuln     POST <dir>/index.php task=search prints searchword unescaped inside a JS string
  patched  searchword is escaped (quote becomes &#039;)
  echo     honeypot: every path prints every form/query value unescaped (no Joomla tag)
JOOMLA2710_DIR: Joomla folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA2710_MODE", "patched")
DIR = os.environ.get("JOOMLA2710_DIR", "")

HOME = ('<html><head><meta name="generator" content="Joomla! - Open Source Content Management" />'
        "</head><body><h1>Home</h1></body></html>")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if urlsplit(self.path).path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if params.get("option") == "com_search" and params.get("task") == "search":
            word = params.get("searchword", "")
            if MODE != "vuln":
                word = html.escape(word)
            self._send(200, '<html><head><meta name="generator" content="Joomla! - Open Source '
                            'Content Management" /></head><body><script>var s = \'%s\';</script>'
                            "</body></html>" % word)
            return
        self._send(200, HOME)

    def do_GET(self):
        self._handle(dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True)))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
