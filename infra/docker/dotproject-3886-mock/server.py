#!/usr/bin/env python3
"""dotProject <= 2.1.2 calendar popup mock — callback parameter reflected XSS (CVE-2008-3886).

Environment:
  DOTPROJECT_MODE   vuln | patched (default)
                      vuln:    the callback parameter is printed raw into the page
                      patched: the callback parameter is HTML-escaped
  DOTPROJECT_DIR    install path ("" = web root, or "/dotproject")
  DOTPROJECT_PAGE   default | reflector
                      reflector: not dotProject - every path echoes the raw request target
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("DOTPROJECT_MODE", "patched")
DIR = os.environ.get("DOTPROJECT_DIR", "").rstrip("/")
PAGE = os.environ.get("DOTPROJECT_PAGE", "default")

TEMPLATE = ('<html><body><form name="frmDate"><input type="hidden" name="cb" value="%s" />'
            '<table class="tbl"><tr><td>Mon</td></tr></table></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        target = self.path
        parts = urlsplit(target)
        q = parse_qs(parts.query, keep_blank_values=True)
        if PAGE == "reflector":
            self._send(200, "<html><body>%s</body></html>" % target)
        elif parts.path == DIR + "/index.php" and q.get("m") == ["public"] and q.get("a") == ["calendar"]:
            cb = q.get("callback", [""])[0]
            cb = cb if MODE == "vuln" else html.escape(cb)
            self._send(200, TEMPLATE % cb)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
