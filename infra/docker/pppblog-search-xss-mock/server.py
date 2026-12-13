#!/usr/bin/env python3
"""pppBLOG search.php q reflected XSS mock (no CVE).

PB_MODE
  vuln      /pppblog/index.php is a pppBLOG page; /pppblog/search.php prints q unescaped
  patched   q is HTML-escaped
  catchall  every path echoes the whole request path unescaped and names pppBLOG (the control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PB_MODE", "patched")
INDEX = '<html><head><meta name="generator" content="pppBLOG 0.3.11"></head><body>Powered by pppBlog</body></html>'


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
        if MODE == "catchall":
            if u.path.endswith("/index.php"):
                return self._send(200, INDEX)
            return self._send(200, "<html><body>>pppBLOG %s</body></html>" % unquote(self.path))
        if u.path == "/pppblog/index.php":
            self._send(200, INDEX)
        elif u.path == "/pppblog/search.php":
            q = unquote(u.query[2:]) if u.query.startswith("q=") else ""
            q = q if MODE == "vuln" else html.escape(q)
            self._send(200, "<html><head><title>>pppBLOG</title></head><body>Search results for %s</body></html>" % q)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
