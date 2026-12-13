#!/usr/bin/env python3
"""WordPress Comment Rating mock — ck-processkarma.php?id=2&action=add&path=<value>&imgIndex= reflected XSS.

WPCRX_MODE:
  vuln     the path parameter is written into the page unescaped, other parameters are escaped
  patched  every parameter is HTML-escaped
  always   the whole query string is echoed raw (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("WPCRX_MODE", "patched")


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
        if u.path != "/wordpress/wp-content/plugins/comment-rating/ck-processkarma.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        path = q.get("path", [""])[0]
        img = q.get("imgIndex", [""])[0]
        if MODE == "always":
            out = unquote(u.query)
        elif MODE == "vuln":
            out = '<img src="%s" alt="%s">' % (path, html.escape(img))
        else:
            out = '<img src="%s" alt="%s">' % (html.escape(path), html.escape(img))
        self._send(200, "<html><body>%s</body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
