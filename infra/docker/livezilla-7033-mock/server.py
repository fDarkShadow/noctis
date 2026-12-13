#!/usr/bin/env python3
"""LiveZilla mobile/chat.php password disclosure mock (CVE-2013-7033).

LZ7033_MODE:
  vuln     <dir>/mobile/chat.php embeds loginName / loginPassword in the page
  patched  the page no longer carries the credentials
  other    another chat product serving a page on the same path without LiveZilla markers
LZ7033_DIR: install folder, default "/livezilla"; other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LZ7033_MODE", "patched")
DIR = os.environ.get("LZ7033_DIR", "/livezilla")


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
        if urlsplit(self.path).path != DIR + "/mobile/chat.php":
            self._send(404, "Not found")
        elif MODE == "vuln":
            self._send(200, "<html><head><title>Livezilla Mobile</title></head><body><script>"
                       "var loginName = 'operator'; var loginPassword = 'noctis-mock-pw';</script></body></html>")
        elif MODE == "patched":
            self._send(200, "<html><head><title>Livezilla Mobile</title></head><body><script>"
                       "var loginName = ''; var loginPass = '';</script></body></html>")
        else:
            self._send(200, "<html><body><script>var loginName = 'x'; var loginPassword = 'y';</script></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
