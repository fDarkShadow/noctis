#!/usr/bin/env python3
"""Joomla Spider Calendar: com_spidercalendar puts "calendar_id" into a query unescaped.

JSCAL_MODE:
  vuln         a quote in "calendar_id" makes the database error (echoing the text) appear
  patched      calendar_id is cast to an integer, a clean page is always shown
  alwayserror  every request prints the same SQL error (control must reject it)
JSCAL_DIR  Joomla folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("JSCAL_MODE", "patched")
DIR = os.environ.get("JSCAL_DIR", "")
PATH = DIR + "/index.php"
ERR = ("<b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
       "version for the right syntax to use near '%s' at line 1")
OK = "<html><body><h1>Calendar</h1></body></html>"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != PATH or params.get("option") != "com_spidercalendar":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror" or (MODE == "vuln" and "'" in params.get("calendar_id", "")):
            self._send(200, ERR % params.get("calendar_id", "") + OK)
        else:
            self._send(200, OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
