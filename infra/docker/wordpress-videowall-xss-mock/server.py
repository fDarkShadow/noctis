#!/usr/bin/env python3
"""WordPress Videowall page_id XSS mock (no CVE).

WVW_MODE
  vuln      /wp-content/plugins/videowall/index.php (also under /wordpress, /wp and /blog) reflects page_id unescaped; other pages do not reflect it
  patched   page_id is HTML-escaped
  catchall  every request reflects page_id unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WVW_MODE", "patched")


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
        name = parse_qs(u.query).get("page_id", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>" + name + "</html>")
        if u.path in ("/wp-content/plugins/videowall/index.php", "/wordpress/wp-content/plugins/videowall/index.php", "/wp/wp-content/plugins/videowall/index.php", "/blog/wp-content/plugins/videowall/index.php"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>" + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
