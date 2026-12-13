#!/usr/bin/env python3
"""Community Server TagSelector.aspx XSS mock (no CVE).

CST_MODE
  vuln      /utility/TagSelector.aspx reflects TagEditor unescaped inside a script block; other pages 404
  patched   TagEditor is HTML-escaped
  catchall  every path reflects TagEditor unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CST_MODE", "patched")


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
        v = parse_qs(u.query).get("TagEditor", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html><script>var x='" + v + "';</script></html>")
        if u.path == "/utility/TagSelector.aspx":
            shown = v if MODE == "vuln" else html.escape(v)
            return self._send(200, "<html><script>var x='" + shown + "';</script></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
