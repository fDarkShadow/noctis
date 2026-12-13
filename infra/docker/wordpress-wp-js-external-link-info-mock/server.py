#!/usr/bin/env python3
# Mock for WordPress WP Js External link Info plugin /wp-content/plugins/wp-js-external-link-info/redirect.php (blog reflected XSS).
#
# WPJS_MODE
#   vuln    : blog is printed unescaped.
#   patched : blog is HTML-escaped.
#   echo    : every path prints the product markers and every query value unescaped (control must catch it).
# WPJS_DIR  folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPJS_MODE", "patched")
DIR = os.environ.get("WPJS_DIR", "")
PAGE = "/wp-content/plugins/wp-js-external-link-info/redirect.php"
PARAM = "blog"
MARKERS = [">here<", "please click"]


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

    def _page(self, value):
        return "<html><body>%s<div>%s</div></body></html>" % (" ".join(MARKERS), value)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, self._page(" ".join(q.values())))
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        v = q.get(PARAM, "")
        self._send(200, self._page(v if MODE == "vuln" else html.escape(v)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
