#!/usr/bin/env python3
"""osCommerce osCsid XSS mock (CVE-2003-1219).

OSC1219_MODE: vuln (osCsid raw in the link) | patched (escaped) | echo (honeypot with the
osCommerce footer: every path prints the raw query). OSC1219_BASE: install dir (default empty).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OSC1219_MODE", "patched")
BASE = os.environ.get("OSC1219_BASE", "")
FOOT = "<p>Powered by <a href=\"http://www.oscommerce.com\">osCommerce</a></p>"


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
        sid = parse_qs(u.query, keep_blank_values=True).get("osCsid", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body><a href=\"index.php?osCsid=%s\">x</a>%s</body></html>" % (sid, FOOT))
        if u.path in (BASE + "/", BASE + "/index.php"):
            if MODE != "vuln":
                sid = html.escape(sid)
            return self._send(200, "<html><body><a href=\"index.php?osCsid=%s\">Catalog</a>%s</body></html>" % (sid, FOOT))
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
