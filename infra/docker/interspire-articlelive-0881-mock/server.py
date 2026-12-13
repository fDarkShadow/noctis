#!/usr/bin/env python3
"""Interspire ArticleLive /newcomment/ ArticleId XSS mock (CVE-2005-0881).

ARTICLELIVE0881_MODE:
  vuln     ArticleId is printed unencoded in a hidden input value
  patched  ArticleId is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("ARTICLELIVE0881_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.33"
    sys_version = ""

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
        # raw request line: http.server does not decode the query
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % "".join(
                '<input type="hidden" value="%s">' % v for v in params.values()))
        elif parts.path == "/newcomment/":
            aid = params.get("ArticleId", "")
            if MODE != "vuln":
                aid = html.escape(aid)
            self._send(200, "<html><body><form><input type=\"hidden\" name=\"ArticleId\" "
                            "value=\"%s\"></form></body></html>" % aid)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
