#!/usr/bin/env python3
"""Omni-Secure mock — /oss7/lib/browsefiles.php and browsefolders.php with ?dir=<directory>.

OSS_MODE:
  vuln     dir=/etc lists a directory naming /etc/passwd and /etc/shadow, other directories an empty listing
  patched  the scripts do not exist (404)
  always   any request returns the /etc listing (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("OSS_MODE", "patched")
LISTING = "<ul><li>/etc/hosts</li><li>/etc/passwd</li><li>/etc/shadow</li></ul>"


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
        if MODE == "patched" or u.path not in ("/oss7/lib/browsefiles.php", "/oss7/lib/browsefolders.php"):
            return self._send(404, "Not found")
        if MODE == "always":
            return self._send(200, LISTING)
        d = parse_qs(u.query).get("dir", [""])[0]
        self._send(200, LISTING if d == "/etc" else "<ul></ul>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
