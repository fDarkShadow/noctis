#!/usr/bin/env python3
"""Web Cookbook searchrecipe.php title reflected XSS mock (no CVE).

WC_MODE
  vuln      /cookbook/index.php links the project path; /cookbook/searchrecipe.php?mode=1&title=<x> prints <x> unescaped
  patched   the title is HTML-escaped
  catchall  every path echoes the whole request path unescaped and index.php carries the project path (the control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WC_MODE", "patched")
INDEX = "<html><body><a href=\"http://sourceforge.net/projects/webcookbook/\">Web Cookbook</a></body></html>"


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
        if MODE == "catchall":
            self._send(200, "<html><body>/projects/webcookbook/ <form action=\"%s\"></form></body></html>" % unquote(self.path))
        elif u.path == "/cookbook/index.php":
            self._send(200, INDEX)
        elif u.path == "/cookbook/searchrecipe.php":
            title = parse_qs(u.query).get("title", [""])[0]
            title = title if MODE == "vuln" else html.escape(title)
            self._send(200, "<html><body>Results for: %s</body></html>" % title)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
