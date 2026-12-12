#!/usr/bin/env python3
"""Zeroboard zboard.php sn1 reflected XSS mock (CVE-2005-0495).

ZB0495_MODE:
  vuln     zboard.php?id=gallery prints the sn1 parameter raw
  patched  the value is HTML-encoded
  echo     honeypot: every request prints the decoded query string raw, with the Zeroboard link
ZB0495_DIR  install sub-directory (default /bbs)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ZB0495_MODE", "patched")
DIR = os.environ.get("ZB0495_DIR", "/bbs")
FOOT = '<a href="http://www.zeroboard.com">Zeroboard</a>'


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
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s%s</body></html>" % (unquote(parts.query), FOOT))
        elif parts.path == DIR + "/zboard.php" and q.get("id") == ["cgi_about"]:
            self._send(200, "<html><body><h1>About</h1>%s</body></html>" % FOOT)
        elif parts.path == DIR + "/zboard.php" and q.get("id") == ["gallery"]:
            v = q.get("sn1", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><body><form><input name=sn1 value='%s'></form>%s</body></html>" % (v, FOOT))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
