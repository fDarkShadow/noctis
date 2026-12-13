#!/usr/bin/env python3
"""AbanteCart limit XSS mock (no CVE).

ABC_MODE
  vuln      /index.php (also under /abantecart and /cart) reflects limit unescaped; other pages do not reflect it
  patched   limit is HTML-escaped
  catchall  every request reflects limit unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ABC_MODE", "patched")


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
        name = parse_qs(u.query).get("limit", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>>AbanteCart< " + name + "</html>")
        if u.path in ("/index.php", "/abantecart/index.php", "/cart/index.php"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>>AbanteCart< " + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
