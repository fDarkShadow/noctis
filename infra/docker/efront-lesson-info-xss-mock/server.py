#!/usr/bin/env python3
"""eFront lesson_info course parameter XSS mock.

EFRONT_LI_MODE:
  vuln     <EFRONT_LI_DIR>/index.php?ctg=lesson_info writes the decoded course value unencoded into an attribute
  patched  the value is HTML-encoded (quotes become entities)
  echo     every .php path writes the value unencoded (control must suppress)
EFRONT_LI_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("EFRONT_LI_MODE", "patched")
BASE = os.environ.get("EFRONT_LI_DIR", "").rstrip("/")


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
        course = q.get("course", [""])[0]
        if MODE == "patched":
            course = html.escape(course, quote=True)
        page = ("<html><body><a href='index.php?ctg=lesson_info&lessons_ID=2&course=%s'>Information for lesson</a>"
                "</body></html>" % course)
        if (u.path == BASE + "/index.php" and q.get("ctg") == ["lesson_info"]) or \
                (MODE == "echo" and u.path.endswith(".php")):
            self._send(200, page)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
