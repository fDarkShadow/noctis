#!/usr/bin/env python3
"""EGroupware jscalendar test page lang parameter XSS mock.

EGW_MODE:
  vuln     <EGW_DIR>/phpgwapi/js/jscalendar/test.php writes the decoded lang value unencoded
  patched  the value is HTML-encoded
  echo     every .php path writes the value unencoded (control must suppress)
  nomarker like vuln but without the calendar test page text
EGW_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("EGW_MODE", "patched")
BASE = os.environ.get("EGW_DIR", "").rstrip("/")
TEST = BASE + "/phpgwapi/js/jscalendar/test.php"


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
        lang = parse_qs(u.query).get("lang", [""])[0]
        if MODE == "patched":
            lang = html.escape(lang)
        title = "" if MODE == "nomarker" else "<title>Test for calendar.php</title>"
        page = "<html><head>%s<script src=\"lang/calendar-%s.js\"></script></head><body></body></html>" % (title, lang)
        if u.path == TEST or (MODE == "echo" and u.path.endswith(".php")):
            self._send(200, page)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
