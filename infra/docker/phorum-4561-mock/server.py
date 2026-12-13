#!/usr/bin/env python3
"""Phorum admin.php PATH_INFO XSS mock (CVE-2011-4561).

PHORUM_MODE:
  vuln     <dir>/admin.php[/extra] prints the extra path unencoded in a form action, Phorum page
  patched  extra path is HTML-encoded
  echo     honeypot: every path prints itself unencoded (no Phorum marker)
PHORUM_DIR: install folder, default "/phorum"; use "" for the web root (other paths answer 404).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHORUM_MODE", "patched")
DIR = os.environ.get("PHORUM_DIR", "/phorum")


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
        path = self.path
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % path)
            return
        prefix = DIR + "/admin.php"
        if not path.startswith(prefix):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        extra = path[len(prefix):]
        if extra and not extra.startswith("/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE != "vuln":
            extra = html.escape(extra)
        self._send(200, '<html><head><title>Phorum Admin</title></head><body>'
                        '<form action="%s/admin.php%s" method="post"><p>Phorum Admin login</p>'
                        "</form></body></html>" % (DIR, extra))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
