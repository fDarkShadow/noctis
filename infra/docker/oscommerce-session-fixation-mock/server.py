#!/usr/bin/env python3
"""osCommerce osCsid session fixation mock (no CVE).

OSCFIX_MODE: vuln (the client-chosen osCsid goes into the links, no cookie issued)
             | patched (a fresh server-side id is issued: Set-Cookie + links carry it)
             | echo (honeypot with the osCommerce footer: every path prints the query's osCsid in a link)
OSCFIX_BASE: install dir (default empty).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OSCFIX_MODE", "patched")
BASE = os.environ.get("OSCFIX_BASE", "")
FOOT = "<p>Powered by <a href=\"http://www.oscommerce.com\">osCommerce</a></p>"
SERVER_SID = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "osCsid=%s; path=/" % cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        sid = parse_qs(u.query, keep_blank_values=True).get("osCsid", [""])[0]
        page = "<html><body><a href=\"index.php?osCsid=%s\">Catalog</a>%s</body></html>"
        if MODE == "echo":
            return self._send(200, page % (sid, FOOT))
        if u.path in (BASE + "/", BASE + "/index.php"):
            if MODE == "vuln":
                return self._send(200, page % (sid, FOOT))
            return self._send(200, page % (SERVER_SID, FOOT), cookie=SERVER_SID)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
