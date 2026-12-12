#!/usr/bin/env python3
"""LiveZilla 3.2.0.2 server.php track module mock — CVE-2010-4276.

LIVEZILLA_MODE:
  vuln     <dir>/server.php?request=track&livezilla=<x> reflects x HTML-encoded inside the
           tracking reply (the form the vulnerable release emits)
  patched  the livezilla parameter is dropped from the reply
  echo     honeypot: every path reflects the decoded query whatever the request value is
LIVEZILLA_DIR: install folder, default "/livezilla"; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIVEZILLA_MODE", "patched")
DIR = os.environ.get("LIVEZILLA_DIR", "/livezilla")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        lz = q.get("livezilla", [""])[0]
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % html.escape(" ".join(sum(q.values(), []))))
            return
        if parts.path != DIR + "/server.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if q.get("request", [""])[0] != "track":
            self._send(200, "<html><body></body></html>")
            return
        shown = html.escape(lz) if MODE == "vuln" else ""
        self._send(200, "<html><body><!-- livezilla tracking -->%s</body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
