#!/usr/bin/env python3
"""Eclipse help system searchView.jsp searchWord XSS mock (CVE-2008-7271).

ECLIPSE_HELP_MODE:
  vuln     /help/index.jsp serves the help title; /help/advanced/searchView.jsp prints searchWord raw in an inline script
  patched  searchWord is JavaScript/HTML-escaped
  echo     honeypot: every path prints every query value unescaped (no Eclipse help title)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ECLIPSE_HELP_MODE", "patched")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        elif parts.path == "/help/index.jsp":
            self._send(200, "<html><head><title>Help - Eclipse Platform</title></head><body>Contents</body></html>")
        elif parts.path == "/help/advanced/searchView.jsp":
            word = params.get("searchWord", "")
            if MODE != "vuln":
                word = html.escape(word).replace("\\", "\\\\")
            self._send(200, '<html><head><title>Search</title></head><body><script>'
                            'function doSearch(){ var w = ("%s"); }</script></body></html>' % word)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
