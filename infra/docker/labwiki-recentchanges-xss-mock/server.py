#!/usr/bin/env python3
"""LabWiki recentchanges.php page_no XSS mock.

LWRC_MODE:
  vuln     <LWRC_DIR>/recentchanges.php writes the decoded page_no unencoded
  patched  page_no is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  nohome   like vuln but index.php lacks the LabWiki markers
LWRC_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("LWRC_MODE", "patched")
BASE = os.environ.get("LWRC_DIR", "").rstrip("/")
NAV = "<a href='index.php'>My Lab</a><a href='wiki.php'>What is Wiki</a>"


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
        if u.path == BASE + "/index.php":
            self._send(200, "<html><body>%s</body></html>" % ("Wiki" if MODE == "nohome" else NAV))
            return
        pn = parse_qs(u.query).get("page_no", [""])[0]
        if MODE == "patched":
            pn = html.escape(pn)
        if u.path == BASE + "/recentchanges.php" or (MODE == "echo" and u.path.endswith(".php")):
            self._send(200, "<html><body>%s<a href='recentchanges.php?page_no=%s'>next</a></body></html>" % (NAV, pn))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
