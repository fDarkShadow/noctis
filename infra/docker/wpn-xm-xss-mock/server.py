#!/usr/bin/env python3
"""WPN-XM web interface page parameter XSS mock.

WPN_MODE:
  vuln     <WPN_DIR>/tools/webinterface/index.php writes the decoded page value unencoded
  patched  page is HTML-encoded
  echo     every .php path in tools/webinterface writes it unencoded (control must suppress)
  nomarker like vuln but the page lacks the Configuration / phpmyadmin entries
WPN_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPN_MODE", "patched")
BASE = os.environ.get("WPN_DIR", "").rstrip("/")
WEB = BASE + "/tools/webinterface/"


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
        page = parse_qs(u.query).get("page", [""])[0]
        if MODE == "patched":
            page = html.escape(page)
        if u.path == WEB + "index.php" or (MODE == "echo" and u.path.startswith(WEB) and u.path.endswith(".php")):
            nav = "" if MODE == "nomarker" else "<ul><li><a>Configuration</a></li><li><a>phpmyadmin</a></li></ul>"
            self._send(200, "<html><body>%s<a href=\"?page=%s\">x</a></body></html>" % (nav, page))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
