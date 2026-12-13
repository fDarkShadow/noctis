#!/usr/bin/env python3
# Mock for the WordPress iFrame Admin Pages main_page.php url reflected XSS.
#
# IFAP_DIR  WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
# IFAP_MODE
#   vuln    : url is printed unescaped inside the form.
#   patched : url is HTML-escaped.
#   echo    : every path prints the decoded POST body unescaped (control must catch it).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("IFAP_MODE", "patched")
DIR = os.environ.get("IFAP_DIR", "")
PAGE = "/wp-content/plugins/iframe-admin-pages/main_page.php"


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
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        form = dict(parse_qsl(raw, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body><h2>iFrame</h2>%s</body></html>" % unquote_plus(raw))
        if urlsplit(self.path).path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        u = form.get("url", "")
        shown = u if MODE == "vuln" else html.escape(u)
        self._send(200, "<html><body><h2>iFrame Admin Pages</h2><input name=\"url\" value=\"%s\"></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
