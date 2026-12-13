#!/usr/bin/env python3
"""Joomla! com_contact category view Itemid XSS mock (no CVE).

JCC_MODE:
  vuln     GET <dir>/index.php?option=com_contact&view=category prints Itemid unencoded in a form action
  patched  Itemid is HTML-escaped
  echo     honeypot: every path prints every query value unencoded
JCC_DIR: Joomla folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JCC_MODE", "patched")
DIR = os.environ.get("JCC_DIR", "")

GEN = '<meta name="generator" content="Joomla! - Open Source Content Management" />'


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
        u = urlsplit(self.path)
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/index.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if params.get("option") == "com_contact" and params.get("view") == "category":
            item = params.get("Itemid", "")
            if MODE != "vuln":
                item = html.escape(item)
            return self._send(200, '<html><head>%s</head><body><form action="/index.php?Itemid=%s" '
                                   'method="post"></form></body></html>' % (GEN, item))
        self._send(200, "<html><head>%s</head><body><h1>Home</h1></body></html>" % GEN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
