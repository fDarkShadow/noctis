#!/usr/bin/env python3
"""my little forum forum_contact parameter XSS mock.

MLF_MODE:
  vuln     <MLF_DIR>/email.php writes the decoded forum_contact value unencoded
  patched  the values are HTML-encoded
  echo     every .php path writes forum_contact unencoded (control must suppress)
MLF_DIR: forum directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MLF_MODE", "patched")
BASE = os.environ.get("MLF_DIR", "").rstrip("/")
PLUGIN = BASE + "/"
PAGE = PLUGIN + "email.php"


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
        msgs = parse_qs(u.query).get("forum_contact", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            self._send(200, "<html><body>%s</body></html>" % "".join("<input type=\"hidden\" name=\"forum_contact\" value=\"%s\">" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
