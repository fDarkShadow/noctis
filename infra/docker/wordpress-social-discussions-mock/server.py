#!/usr/bin/env python3
"""WordPress Social Discussions plugin social-discussions-networkpub.php mock (no CVE).

GET <dir>/wp-content/plugins/social-discussions/social-discussions-networkpub.php
    answers a PHP fatal error naming the script (display_errors on)

WSD_MODE:
  vuln     the fatal error with the absolute path is printed
  patched  the script answers an empty 200 (errors hidden)
  echo     honeypot: every path prints the same fatal error
WSD_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WSD_MODE", "patched")
DIR = os.environ.get("WSD_DIR", "")
PATH = "/wp-content/plugins/social-discussions/social-discussions-networkpub.php"
ERR = ("<br />\n<b>Fatal error</b>:  Call to undefined function add_action() in "
       "<b>/var/www/html/wp-content/plugins/social-discussions/social-discussions-networkpub.php</b> "
       "on line <b>3</b><br />\n")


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ERR)
        if path == DIR + PATH:
            return self._send(200, ERR if MODE == "vuln" else "")
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
