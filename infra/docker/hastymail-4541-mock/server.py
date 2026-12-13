#!/usr/bin/env python3
"""Hastymail2 rs parameter XSS mock (CVE-2011-4541).

HASTYMAIL_XSS_MODE:
  vuln     POST <dir>/index.php?page=mailbox prints the rs field raw
  patched  the rs field is HTML-encoded
  echo     honeypot: every path prints every posted/query value unencoded
HASTYMAIL_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HASTYMAIL_XSS_MODE", "patched")
DIR = os.environ.get("HASTYMAIL_DIR", "")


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

    def _handle(self, form):
        parts = urlsplit(self.path)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(list(query.values()) + list(form.values())))
        elif parts.path == DIR + "/index.php" and query.get("page") == "mailbox":
            rs = form.get("rs", "")
            if MODE != "vuln":
                rs = html.escape(rs)
            self._send(200, "<html><body><h2>Hastymail2 - Drafts</h2><div>%s</div></body></html>" % rs)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = dict(parse_qsl(self.rfile.read(length).decode(), keep_blank_values=True))
        self._handle(form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
