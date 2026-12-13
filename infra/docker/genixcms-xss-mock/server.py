#!/usr/bin/env python3
"""GeniXCMS index.php page parameter XSS mock.

GX_MODE:
  vuln     <GX_DIR>/index.php[/] writes the decoded page value unencoded
  patched  page is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  nohome   like vuln but the home page lacks the GeniXCMS marker
GX_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("GX_MODE", "patched")
BASE = os.environ.get("GX_DIR", "").rstrip("/")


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
        q = parse_qs(u.query)
        page = q.get("page", [""])[0]
        if MODE == "patched":
            page = html.escape(page)
        path = u.path.rstrip("/")
        meta = "" if MODE == "nohome" else "<meta name=\"generator\" content=\"GeniXCMS 0.0.1\">"
        if path == BASE + "/index.php" or (MODE == "echo" and path.startswith(BASE + "/") and path.endswith(".php")):
            self._send(200, "<html><head>%s</head><body><a href='?page=%s'>next</a></body></html>" % (meta, page))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
