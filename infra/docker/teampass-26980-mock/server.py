#!/usr/bin/env python3
"""TeamPass index page query string XSS mock (CVE-2022-26980).

TP26980_MODE:
  vuln     GET <dir>/ prints the decoded query string unencoded inside the page
  echo_title  every path has a TeamPass title and reflects the decoded query unencoded
  patched  the query string is HTML-escaped
  echo     honeypot: every path echoes the request line and the decoded query (no <title>)
TP26980_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TP26980_MODE", "patched")
DIR = os.environ.get("TP26980_DIR", "")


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
        query = unquote(parts.query)
        if MODE == "echo_title":
            # hostile echo: a TeamPass <title> on every path and the query reflected everywhere
            self._send(200, "<html><head><title>Teampass</title></head><body>%s</body></html>" % query)
            return
        if MODE == "echo":
            # request echo: the raw request line (which may hold "teampass" in the path) and the decoded query
            self._send(200, "<html><body><pre>%s</pre>\n%s</body></html>" % (self.requestline, query))
            return
        if parts.path in (DIR + "/", DIR + "/index.php"):
            if MODE != "vuln":
                query = html.escape(query, quote=True)
            self._send(200, "<html><head><title>Teampass</title></head><body>"
                            "<form action='index.php?%s'><input name='login'></form></body></html>" % query)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
