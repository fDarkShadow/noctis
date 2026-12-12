#!/usr/bin/env python3
"""ht://Dig htsearch.cgi words XSS mock (CVE-2002-2010).

HTDIG2010_MODE:
  vuln     <dir>/htsearch.cgi prints words unencoded in the result page
  patched  words is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with an ht://Dig mention
HTDIG2010_DIR: CGI folder, default /cgi-bin; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HTDIG2010_MODE", "patched")
DIR = os.environ.get("HTDIG2010_DIR", "/cgi-bin").rstrip("/")
LOGIN = ("<html><head><title>Search results</title></head><body><h2>ht://Dig</h2>"
         "<form action=htsearch.cgi><p>Search results for: <b>%s</b></p></form></body></html>")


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
            self._send(200, "<html><body>ht://Dig %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/htsearch.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        value = params.get("words", "")
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, LOGIN % value)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
