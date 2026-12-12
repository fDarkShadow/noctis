#!/usr/bin/env python3
"""Koha OPAC search sort_by reflected XSS mock (CVE-2014-9446).

KOHA_MODE:
  vuln     opac-search.pl prints sort_by raw inside a hidden input value
  patched  the value is HTML-encoded
  echo     honeypot without the Koha OPAC page: every path prints the decoded query string raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("KOHA_MODE", "patched")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == "/cgi-bin/koha/opac-search.pl":
            v = parse_qs(parts.query).get("sort_by", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><body><a href=\"/login\">Log in</a>"
                            '<input type="hidden" name="sort_by" value="%s"></body></html>' % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
