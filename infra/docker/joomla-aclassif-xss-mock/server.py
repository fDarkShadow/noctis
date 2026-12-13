#!/usr/bin/env python3
"""Joomla! Aclassif component query string XSS mock.

ACLASSIF_MODE:
  vuln     <ACLASSIF_DIR>/index.php/component/aclassif/ writes the decoded query string unencoded into a script block
  patched  the query string is HTML-encoded
  echo     every /index.php/component/<x>/ route writes it unencoded (control must suppress)
ACLASSIF_DIR: Joomla directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ACLASSIF_MODE", "patched")
BASE = os.environ.get("ACLASSIF_DIR", "").rstrip("/")
PREFIX = BASE + "/index.php/component/"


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
        p = u.path
        if p.rstrip("/") == PREFIX.rstrip("/") + "/aclassif" or (MODE == "echo" and p.startswith(PREFIX)):
            q = unquote(u.query)
            if MODE == "patched":
                q = html.escape(q)
            self._send(200, "<html><head><script>var u='/index.php?option=com_aclassif&q=%s';</script></head>"
                       "<body>Classifieds</body></html>" % q)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
