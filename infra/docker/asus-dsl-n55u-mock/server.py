#!/usr/bin/env python3
"""ASUS DSL-N55U reflected XSS mock (no CVE).

GET /                          401 with WWW-Authenticate: Basic realm="DSL-N55U"
GET /<anything><script>...     error page printing the request path

DSLN55U_MODE
  vuln     the request path is printed unescaped (with cloud_sync.asp?flag and >location)
  patched  the request path is HTML-escaped
  other    vulnerable page but another realm (gate)
  echo     every path returns a page with the tag but no router markers
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DSLN55U_MODE", "patched")
REALM = 'Basic realm="RT-AC66U"' if MODE == "other" else 'Basic realm="DSL-N55U"'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, hdr=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (hdr or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = unquote(self.path)
        if raw == "/":
            return self._send(401, "<html>Unauthorized</html>", {"WWW-Authenticate": REALM})
        shown = raw if MODE in ("vuln", "other", "echo") else html.escape(raw)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % shown)
        self._send(404, '<html><body><a href="cloud_sync.asp?flag=1">sync</a>'
                   '<div>&gt;</div><script>var u="x";</script><p>>location</p><p>%s</p></body></html>' % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
