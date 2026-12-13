#!/usr/bin/env python3
"""WordPress Bonuspressx ar_submit n XSS mock (no CVE).

WBX_MODE
  vuln      /wp-content/plugins/bonuspressx/inc/ar_submit.php (also under /wordpress, /wp and /blog) reflects n unescaped; other pages do not reflect it
  patched   n is HTML-escaped
  catchall  every request reflects n unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WBX_MODE", "patched")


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
        name = parse_qs(u.query).get("n", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>" + name + "</html>")
        if u.path in ("/wp-content/plugins/bonuspressx/inc/ar_submit.php", "/wordpress/wp-content/plugins/bonuspressx/inc/ar_submit.php", "/wp/wp-content/plugins/bonuspressx/inc/ar_submit.php", "/blog/wp-content/plugins/bonuspressx/inc/ar_submit.php"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>" + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
