#!/usr/bin/env python3
"""Bitweaver users/register.php path-info XSS mock.

BW_MODE:
  vuln     <BW_DIR>/users/register.php/<suffix> echoes the decoded path suffix unencoded in a script block
  patched  the suffix is HTML-encoded
  echo     every .php path under users/ echoes the suffix unencoded (control must suppress)
BW_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BW_MODE", "patched")
BASE = os.environ.get("BW_DIR", "").rstrip("/")
USERS = BASE + "/users/"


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
        path = unquote(self.path)
        script, sep, info = path.partition(".php")
        page = script + sep
        ok = page == USERS + "register.php" or (MODE == "echo" and page.startswith(USERS) and sep)
        if ok:
            if MODE == "patched":
                info = html.escape(info)
            self._send(200, "<html><body><script>var x=\"%s\";</script><form action=\"register.php\"></form></body></html>" % info)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
