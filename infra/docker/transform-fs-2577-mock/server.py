#!/usr/bin/env python3
"""Transform Foundation Server document.pdf pn XSS mock (CVE-2014-2577).

TFS_MODE:
  vuln     <dir>/TransformContentCenter/index.fsp/document.pdf?pn=X prints X raw in an error page
  patched  X is HTML-encoded
  echo     catch-all: every path prints the pn value raw; the sign-out page is served at <dir>/Presenter/index.fsp
TFS_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere except the sign-out page).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TFS_MODE", "patched")
DIR = os.environ.get("TFS_DIR", "").rstrip("/")
NOT_FOUND = "<html><body><h1>Not Found</h1></body></html>"
DOC = DIR + "/TransformContentCenter/index.fsp/document.pdf"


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
        if parts.path == DIR + "/Presenter/index.fsp":
            self._send(200, "<html><body>Bottomline Technologies - Transform Content Center</body></html>")
            return
        if MODE != "echo" and parts.path != DOC:
            self._send(404, NOT_FOUND)
            return
        pn = parse_qs(parts.query).get("pn", [""])[0]
        if MODE == "patched":
            pn = html.escape(pn)
        self._send(500, "<html><body><h2>An unexpected error occurred</h2><p>Page: %s</p></body></html>" % pn)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
