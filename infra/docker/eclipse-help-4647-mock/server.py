#!/usr/bin/env python3
"""Eclipse help system content.jsp query string XSS mock (CVE-2010-4647).

ECLIPSE_CONTENT_MODE:
  vuln     /help/index.jsp serves the help title; /help/advanced/content.jsp copies the raw query string into a frame tag
  patched  the query string is HTML-encoded
  echo     honeypot: every path prints the raw query string (no Eclipse help title)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ECLIPSE_CONTENT_MODE", "patched")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % query)
        elif parts.path == "/help/index.jsp":
            self._send(200, "<html><head><title>Help - Eclipse Platform</title></head><body>Contents</body></html>")
        elif parts.path == "/help/advanced/content.jsp":
            if MODE != "vuln":
                query = html.escape(query)
            self._send(200, "<html><body><iframe src='toc.jsp?%s'></iframe></body></html>" % query)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
