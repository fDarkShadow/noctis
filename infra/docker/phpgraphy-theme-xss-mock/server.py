#!/usr/bin/env python3
"""phpGraphy header.inc.php theme_dir XSS mock (no CVE).

PGT_MODE
  vuln      /phpgraphy and the web root header.inc.php reflect theme_dir unescaped; other pages do not reflect it
  patched   theme_dir is HTML-escaped
  catchall  every request reflects theme_dir unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PGT_MODE", "patched")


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

    def _page(self, val):
        return "<html><head><link rel=stylesheet href=\"phpgraphy.css\"></head><body><div class=\"" + val + "\"></div></body></html>"

    def do_GET(self):
        u = urlsplit(self.path)
        val = parse_qs(u.query).get("theme_dir", [""])[0]
        if MODE == "catchall":
            return self._send(200, self._page(val))
        if u.path in ("/phpgraphy/themes/default/header.inc.php", "/themes/default/header.inc.php"):
            shown = val if MODE == "vuln" else html.escape(val)
            return self._send(200, self._page(shown))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
