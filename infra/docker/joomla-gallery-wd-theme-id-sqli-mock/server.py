#!/usr/bin/env python3
"""Joomla! Gallery WD component theme_id SQL injection mock.

GALLERYWD_MODE:
  vuln     index.php?option=com_gallery_wd prints a MySQL syntax error echoing a malformed theme_id
  patched  theme_id is cast to an integer, the page renders normally
  echo     honeypot: every request prints the syntax error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GALLERYWD_MODE", "patched")
ERR = "<b>Warning</b>: You have an error in your SQL syntax; check the manual near '%s' at line 1"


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
        q = parse_qs(u.query)
        theme = q.get("theme_id", ["1"])[0]
        if MODE == "echo":
            return self._send(200, ERR % "SQL-INJECTION-TEST(")
        if u.path != "/index.php" or q.get("option", [""])[0] != "com_gallery_wd":
            return self._send(404, "Not found")
        if MODE == "vuln" and not theme.isdigit():
            return self._send(200, ERR % theme[theme.find("SQL-INJECTION-TEST"):][:60] if "SQL-INJECTION-TEST" in theme else ERR % theme[:20])
        self._send(200, "<html><body>Gallery</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
