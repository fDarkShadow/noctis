#!/usr/bin/env python3
"""WordPress silverOrchid theme search XSS mock (no CVE).

WSO_MODE
  vuln      / (also under /wordpress, /wp and /blog) reflects s unescaped; other pages do not reflect it
  patched   s is HTML-escaped
  catchall  every request reflects s unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WSO_MODE", "patched")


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
        name = parse_qs(u.query).get("s", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>silverorchid >gazpo " + name + "</html>")
        if u.path in ("/", "/wordpress/", "/wp/", "/blog/"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>silverorchid >gazpo " + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
