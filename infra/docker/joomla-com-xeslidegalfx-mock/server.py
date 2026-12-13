#!/usr/bin/env python3
"""Joomla com_xeslidegalfx mock — id parameter SQL injection.

XESG_MODE:
  vuln     a single quote in id prints a mysql_fetch_row() warning in the page.
  patched  id is cast to an integer: never an error.
  echo     honeypot printing the whole query string on every page (no database error).
XESG_DIR  install folder, default "".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("XESG_MODE", "patched")
DIR = os.environ.get("XESG_DIR", "")
HOME = "<html><body><h1>Slide gallery</h1></body></html>"
ERR = "Warning: mysql_fetch_row(): supplied argument is not a valid MySQL result resource in /var/www/components/com_xeslidegalfx/xeslidegalfx.php on line 42"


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
        if MODE == "echo":
            return self._send(200, HOME + "<pre>" + unquote_plus(u.query) + "</pre>")
        if u.path == DIR + "/index.php":
            q = parse_qs(u.query, keep_blank_values=True)
            pid = q.get("id", [""])[0]
            body = "<html><body><h1>Detail</h1>"
            if MODE == "vuln" and "'" in pid:
                body += "<b>" + ERR + "</b>"
            return self._send(200, body + "</body></html>")
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
