#!/usr/bin/env python3
"""Dolphin mock — /index.php page and /modules/boonex/custom_rss/post_mod_crss.php?relocate=<value>.

DOL_MODE:
  vuln     relocate is printed raw into the page
  patched  relocate is HTML-escaped (quotes become &quot;)
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("DOL_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/index.php":
            return self._send(200, "<html><body>Powered by Dolphin</body></html>")
        if u.path == "/modules/boonex/custom_rss/post_mod_crss.php":
            f = unquote(u.query[9:]) if u.query.startswith("relocate=") else ""
            if MODE != "vuln":
                f = html.escape(f)
            return self._send(200, "<html><body><a href=\"%s\">go</a></body></html>" % f)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
