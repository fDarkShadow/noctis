#!/usr/bin/env python3
"""WordPress Flexolio theme inc/thumb.php src reflected XSS mock.

FLEXOLIO_XSS_MODE:
  vuln     /wp-content/themes/flexolio/inc/thumb.php reflects src unescaped in its not-found page
  patched  src is HTML-escaped
  echo     honeypot: any path answers 200 and reflects the src parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLEXOLIO_XSS_MODE", "patched")
PAGE = "/wp-content/themes/flexolio/inc/thumb.php"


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

    @staticmethod
    def _page(q):
        return "<html><body>file not found: %s</body></html>" % q

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("src", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != PAGE:
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, self._page(q))
        self._send(200, self._page(html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
