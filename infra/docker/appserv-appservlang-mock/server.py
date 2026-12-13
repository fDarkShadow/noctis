#!/usr/bin/env python3
# Mock for the AppServ Open Project index.php (appservlang reflected XSS).
#
# APSV_MODE
#   vuln    : appservlang is printed unescaped inside an attribute.
#   patched : appservlang is HTML-escaped.
#   echo    : every path prints every query value unescaped (control must catch it).
# APSV_DIR  folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("APSV_MODE", "patched")
DIR = os.environ.get("APSV_DIR", "")
PAGE = "/index.php"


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><title>AppServ Open Project 2.5.10</title><body>%s</body></html>" % " ".join(q.values()))
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        v = q.get("appservlang", "")
        shown = v if MODE == "vuln" else html.escape(v)
        self._send(200, "<html><title>AppServ Open Project 2.5.10</title><body><input name=\"lang\" value=\"%s\"></body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
