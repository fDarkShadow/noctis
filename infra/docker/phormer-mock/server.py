#!/usr/bin/env python3
"""Phormer gallery: front page and the "photo does not exist" alert of index.php?p= (escaped when patched).
PHORMER_DIR moves the gallery under a subdirectory."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("PHORMER_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = os.environ.get("PHORMER_DIR", "")
        footer = '<a href="http://p.horm.org/er">Phormer %s</a>' % ("3.31" if VULN else "3.35")
        if url.path not in (base + "/", base + "/index.php"):
            self._send(404, "Not found")
            return
        alert = ""
        photo = parse_qs(url.query).get("p")
        if photo:
            value = photo[0] if VULN else escape(photo[0])
            alert = '<div class="alert_msg">The requested photo [pid = %s] does not exist!</div>' % value
        self._send(200, "<html><head><title>My PhotoGallery</title></head><body>%s%s</body></html>" % (alert, footer))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
