#!/usr/bin/env python3
"""Gallarific mock — search.php 'query' reflected XSS (CVE-2008-1326).

search.php writes the query parameter back into the search form without
encoding it. Modes (GALLARIFIC_MODE):
  vuln     raw query written back.
  echo     vuln + every other path also echoes the query (TN: witness).
  patched  query HTML-encoded.
GALLARIFIC_DIR (default "/photos") is the install prefix.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GALLARIFIC_MODE", "patched")
DIR = os.environ.get("GALLARIFIC_DIR", "/photos").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == DIR + "/search.php":
            v = q.get("query", [""])[0]
            shown = v if MODE in ("vuln", "echo") else html.escape(v)
            self._send(200, '<html><body><h1>Gallarific</h1><form action="search.php">'
                       '<input type="text" name="query" value="%s"></form></body></html>\n' % shown)
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
