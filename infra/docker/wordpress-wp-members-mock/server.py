#!/usr/bin/env python3
# Mock for the WordPress WP-Members plugin registration form (first_name reflected XSS).
#
# WPMEM_MODE
#   vuln    : first_name is printed unescaped in the registration form.
#   patched : first_name is HTML-escaped.
#   echo    : every path prints every POSTed value unescaped (control must catch it).
# WPMEM_DIR  WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPMEM_MODE", "patched")
DIR = os.environ.get("WPMEM_DIR", "")
PAGE = "/wp-login.php"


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

    def _form(self, first):
        return ("<html><body><form method=\"post\"><input name=\"user_login\" value=\"\">"
                "<input name=\"first_name\" value=\"%s\">"
                "<input type=\"submit\" name=\"wp-submit\" value=\"Register\"></form></body></html>" % first)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % parts.query)
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        self._send(200, self._form(""))

    def do_POST(self):
        parts = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(q.values()))
        if parts.path != DIR + PAGE or "action=register" not in parts.query:
            return self._send(404, "<html><body>Not found</body></html>")
        v = q.get("first_name", "")
        shown = v if MODE == "vuln" else html.escape(v)
        self._send(200, self._form(shown))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
