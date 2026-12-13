#!/usr/bin/env python3
"""XOOPS newbb viewtopic.php forum reflected XSS mock (CVE-2004-2756).

XOOPS_MODE:
  vuln     modules/newbb/viewtopic.php prints the forum parameter raw
  patched  the value is HTML-encoded
  echo     honeypot: every path prints the decoded query string raw
XOOPS_DIR  optional install sub-directory (e.g. /xoops)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XOOPS_MODE", "patched")
DIR = os.environ.get("XOOPS_DIR", "")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
        elif parts.path == DIR + "/modules/newbb/viewtopic.php":
            v = parse_qs(parts.query).get("forum", [""])[0]
            if MODE != "vuln":
                v = html.escape(v)
            self._send(200, "<html><head><title>XOOPS</title></head><body>"
                            '<a href="viewforum.php?forum=%s">Back to forum</a></body></html>' % v)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
