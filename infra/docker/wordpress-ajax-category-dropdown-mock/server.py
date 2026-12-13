#!/usr/bin/env python3
# Mock for the WordPress Ajax Category Dropdown plugin request handler (category_id reflected XSS).
#
# WPACD_MODE
#   vuln    : category_id is printed unescaped inside an attribute.
#   patched : category_id is HTML-escaped.
#   echo    : every path prints every query value unescaped (control must catch it).
# WPACD_DIR  WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPACD_MODE", "patched")
DIR = os.environ.get("WPACD_DIR", "")
PAGE = "/wp-content/plugins/ajax-category-dropdown/includes/dhat-ajax-cat-dropdown-request.php"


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
            return self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        v = q.get("category_id", "")
        shown = v if MODE == "vuln" else html.escape(v)
        self._send(200, "<select id=\"cat\" data-category=\"%s\"></select>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
