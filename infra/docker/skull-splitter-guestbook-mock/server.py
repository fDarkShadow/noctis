#!/usr/bin/env python3
"""Skull-Splitter PHP Guestbook footer mock.

SSG_MODE
  vuln     /guestbook/guestbook.php prints version 2.2; other paths 404
  fixed    guestbook.php prints version 2.3 (not reported)
  patched  guestbook.php absent
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SSG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE in ("vuln", "fixed") and self.path.split("?")[0] == "/guestbook/guestbook.php":
            v = "2.2" if MODE == "vuln" else "2.3"
            return self._send(200, "<html><body><h1>Guestbook</h1><p>Powered by <a href=\"x\">Skull-Splitter's PHP Guestbook " + v + "</a></p></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
