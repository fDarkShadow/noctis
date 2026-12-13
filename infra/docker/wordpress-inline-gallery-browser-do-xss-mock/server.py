#!/usr/bin/env python3
"""WordPress Inline Gallery browser.php do XSS mock.

INLINEGAL_MODE:
  vuln     /index.php/<path info> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("INLINEGAL_MODE", "patched")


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
        if u.path != "/wp-content/plugins/inline-gallery/browser/browser.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if MODE == "echo":
            val = next(iter(q.values()), [""])[0]
        else:
            val = q.get("do", [""])[0]
            if MODE != "vuln":
                val = html.escape(val)
        return self._send(200, "<html><body>Browser: %s</body></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
