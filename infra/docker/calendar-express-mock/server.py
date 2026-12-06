#!/usr/bin/env python3
"""PHP Lite Calendar Express mock — search.php reflected XSS (allwords).

Environment:
  CALEXP_MODE   vuln | patched (allwords HTML-encoded)
  CALEXP_DIR    install path ("/calendarexpress" by default, "" = web root)
  CALEXP_PAGE   default | decoy
                  decoy: generic reflector without the Calendar Express footer
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("CALEXP_MODE", "patched")
DIR = os.environ.get("CALEXP_DIR", "/calendarexpress").rstrip("/")
PAGE = os.environ.get("CALEXP_PAGE", "default")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/search.php":
            return self._send(404, "Not found")
        words = parse_qs(u.query).get("allwords", [""])[0]
        shown = words if (MODE == "vuln" or PAGE == "decoy") else html.escape(words)
        foot = ("" if PAGE == "decoy"
                else "<p>Calendar Express 2.2 [Powered by Phplite.com]</p>")
        self._send(200, "<html><head><title>Search</title></head><body>"
                        "<h1>Search results for: %s</h1><p>No events found.</p>%s"
                        "</body></html>" % (shown, foot))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
