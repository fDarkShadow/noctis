#!/usr/bin/env python3
"""Joomla 1.6.0 query string parameter name XSS mock.

JOOMLA_QS_MODE:
  vuln     <JOOMLA_QS_DIR>/index.php/using-joomla/extensions/templates writes the twice-decoded parameter
           names unencoded into the page; other routes under index.php/ answer 404
  patched  the names are HTML-encoded
  echo     every route under index.php/ writes them unencoded (control must suppress)
JOOMLA_QS_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("JOOMLA_QS_MODE", "patched")
BASE = os.environ.get("JOOMLA_QS_DIR", "").rstrip("/")
ROUTE = BASE + "/index.php/using-joomla/extensions/templates"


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
        known = u.path == ROUTE or (MODE == "echo" and u.path.startswith(BASE + "/index.php/"))
        if not known:
            self._send(404, "Not found")
            return
        out = []
        for part in u.query.split("&"):
            name = unquote(unquote(part))
            if MODE == "patched":
                name = html.escape(name)
            out.append(name)
        form = "<form action='/index.php?%s' method='post'></form>" % "&".join(out)
        self._send(200, "<html><body>Templates %s</body></html>" % form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
