#!/usr/bin/env python3
"""Snif index.php path parameter XSS mock.

SNIF_MODE:
  vuln     <SNIF_DIR>/index.php writes the decoded path value unencoded in the page title
  patched  path is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  body     like vuln but the value lands in the body, not right before </title>
SNIF_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SNIF_MODE", "patched")
BASE = os.environ.get("SNIF_DIR", "").rstrip("/")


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
        path = parse_qs(u.query).get("path", [""])[0]
        if MODE == "patched":
            path = html.escape(path)
        if u.path == BASE + "/index.php" or (MODE == "echo" and u.path.startswith(BASE + "/") and u.path.endswith(".php")):
            if MODE == "body":
                self._send(200, "<html><head><title>snif</title></head><body>%s</body></html>" % path)
            else:
                self._send(200, "<html><head><title>snif %s</title></head><body>files</body></html>" % path)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
