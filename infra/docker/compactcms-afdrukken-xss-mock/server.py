#!/usr/bin/env python3
"""CompactCMS afdrukken.php page parameter XSS mock.

CCMS_MODE:
  vuln     <CCMS_DIR>/afdrukken.php echoes the decoded page parameter unencoded
  patched  the parameter is HTML-encoded
  echo     every .php path echoes the parameter unencoded (control must suppress)
CCMS_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CCMS_MODE", "patched")
BASE = os.environ.get("CCMS_DIR", "").rstrip("/")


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
        if u.path == BASE + "/afdrukken.php" or (MODE == "echo" and u.path.endswith(".php")):
            self._send(200, "<html><body><h1>Print</h1><p>%s</p></body></html>" % page)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
