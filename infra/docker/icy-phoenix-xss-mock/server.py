#!/usr/bin/env python3
"""Icy Phoenix index.php query string XSS mock.

ICYPHOENIX_MODE:
  vuln     <ICYPHOENIX_DIR>/index.php writes the decoded query string unencoded
  patched  the query string is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  nohome   like vuln but index.php lacks the Icy Phoenix footer
ICYPHOENIX_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ICYPHOENIX_MODE", "patched")
BASE = os.environ.get("ICYPHOENIX_DIR", "").rstrip("/")
FOOTER = "Powered by <a href=\"http://www.icyphoenix.com\">Icy Phoenix</a> based on <a>phpBB</a>"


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
        q = unquote(u.query)
        if MODE == "patched":
            q = html.escape(q)
        if u.path == BASE + "/index.php" or (MODE == "echo" and u.path.endswith(".php")):
            foot = "" if MODE == "nohome" else FOOTER
            self._send(200, "<html><body><a href=\"index.php?%s\">Home</a><div>%s</div></body></html>" % (q, foot))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
