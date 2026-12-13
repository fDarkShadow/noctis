#!/usr/bin/env python3
"""Andy's PHP Knowledgebase login form XSS mock.

APHPKB_MODE:
  vuln     POST <APHPKB_DIR>/login.php echoes the decoded username unencoded
  patched  the username is HTML-encoded
  echo     every POST path echoes the body unencoded (control must suppress)
APHPKB_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, parse_qs

from mocklib import serve

MODE = os.environ.get("APHPKB_MODE", "patched")
BASE = os.environ.get("APHPKB_DIR", "").rstrip("/")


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
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        user = parse_qs(raw).get("username", [""])[0]
        if MODE == "echo" or self.path == BASE + "/login.php":
            if MODE == "patched":
                user = html.escape(user)
            self._send(200, "<html><form><input name=\"username\" value=\"%s\"></form></html>" % user)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
