#!/usr/bin/env python3
"""phpBugTracker query.php form parameter reflected XSS mock.

PHPBT_XSS_MODE:
  vuln     /phpbt/query.php reflects form unescaped
  patched  form is HTML-escaped
  echo     honeypot: every path returns a page reflecting form
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPBT_XSS_MODE", "patched")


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
        return ('<html><body><form><input name="form" value="%s"></form>'
                '<p>phpBugTracker</p></body></html>' % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("form", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != "/phpbt/query.php":
            return self._send(404, "Not found")
        self._send(200, self._page(q if MODE == "vuln" else html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
