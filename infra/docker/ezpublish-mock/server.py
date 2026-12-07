#!/usr/bin/env python3
"""eZ publish 2.2.7 mock — CVE-2003-0310 (/search/ SearchText reflected XSS).

EZPUBLISH_MODE:
  vuln      SearchText printed raw in the results text
  patched   SearchText HTML-escaped
  static    page always carries the NASL's fixed script string, ignores input
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("EZPUBLISH_MODE", "patched")
DIRS = ("", "/ezpublish")
FOOT = "<hr>Powered by eZ publish 2.2.7</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for d in DIRS:
            if d and path.startswith(d + "/"):
                path = path[len(d):]
        if path.rstrip("/") == "/search":
            q = parse_qs(u.query)
            text = q.get("SearchText", [""])[0]
            if MODE == "vuln":
                shown = text
            elif MODE == "static":
                shown = "<script>window.alert(document.cookie);</script>"
            else:
                shown = escape(text)
            self._send(200, "<html><body><h1>Search</h1><form><input name=\"SearchText\" "
                       "value=\"%s\"></form><p>No results for %s</p>%s"
                       % (escape(text), shown, FOOT))
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
