#!/usr/bin/env python3
"""WP-Stats-Dashboard select-trend.php onchange reflected XSS mock.

WPSD_MODE:
  vuln     select-trend.php reflects onchange unescaped (root, /wordpress, /blog)
  patched  the parameter is HTML-escaped
  echo     honeypot: every path returns a page reflecting the parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSD_MODE", "patched")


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
        return ('<html><body><form><b>%s</b></form>'
                '<p>Wiki</p></body></html>' % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("onchange", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        p = u.path
        for b in ("/wordpress", "/blog"):
            if p.startswith(b + "/"):
                p = p[len(b):]
        if p != "/wp-content/plugins/wp-stats-dashboard/view/admin/blocks/select-trend.php":
            return self._send(404, "Not found")
        self._send(200, self._page(q if MODE == "vuln" else html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
