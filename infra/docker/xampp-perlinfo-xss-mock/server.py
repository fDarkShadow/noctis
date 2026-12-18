#!/usr/bin/env python3
"""XAMPP perlinfo.pl path-info XSS mock.

XP_MODE:
  vuln     <XP_DIR>/perlinfo.pl/<info> echoes the decoded path info unencoded
  patched  the path info is HTML-encoded
  echo     every .pl path echoes it unencoded (control must suppress)
XP_DIR: installation directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("XP_MODE", "patched")
BASE = os.environ.get("XP_DIR", "").rstrip("/")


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
        script, sep, info = path.partition(".pl")
        page = script + sep
        ok = page == BASE + "/perlinfo.pl" or (MODE == "echo" and page.startswith(BASE + "/") and sep)
        if ok:
            if MODE == "patched":
                info = html.escape(info)
            self._send(200, "<html><body><h1>Perl environment</h1><a href=\"perlinfo.pl%s\">reload</a></body></html>" % info)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
