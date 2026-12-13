#!/usr/bin/env python3
"""WordPress PHP Speedy plugin admin_container.php title mock (no CVE).

GET <dir>/wp-content/plugins/php_speedy_wp/libs/php_speedy/view/admin_container.php?title=<value>

WPST_MODE:
  vuln     title is printed unencoded inside <title>
  patched  title is HTML-escaped
  echo     honeypot: every path prints every query value unencoded
WPST_DIR: application folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WPST_MODE", "patched")
DIR = os.environ.get("WPST_DIR", "")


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
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
        if u.path != DIR + "/wp-content/plugins/php_speedy_wp/libs/php_speedy/view/admin_container.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        name = params.get("title", "")
        if MODE != "vuln":
            name = html.escape(name)
        return self._send(200, "<html><head><title>%s</title></head><body>PHP Speedy</body></html>" % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
