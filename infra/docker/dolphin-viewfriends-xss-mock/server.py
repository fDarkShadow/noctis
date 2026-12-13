#!/usr/bin/env python3
"""Dolphin mock — /index.php page and /viewFriends.php?...&online_only=<value>.

DOLVF_MODE:
  vuln     online_only is printed raw into the page
  patched  online_only is HTML-escaped (quotes become &quot;)
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DOLVF_MODE", "patched")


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
        if u.path == "/viewFriends.php":
            f = dict(parse_qsl(u.query, keep_blank_values=True)).get("online_only", "")
            if MODE != "vuln":
                f = html.escape(f)
            return self._send(200, "<html><body><input type=\"hidden\" name=\"online_only\" value='%s'> Powered by Dolphin from BoonEx</body></html>" % f)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
