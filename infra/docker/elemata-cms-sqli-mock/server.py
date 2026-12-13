#!/usr/bin/env python3
"""Elemata CMS mock — /elemata/index.php landing and ?id=<value> SQL injection.

ELEM_MODE:
  vuln     a quote in id makes the database syntax error print (with the value); no quote, no error
  patched  id is cast to an integer, nothing printed
  always   every request prints the error (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ELEM_MODE", "patched")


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
        if u.path != "/elemata/index.php":
            return self._send(404, "Not found")
        if "id" not in q:
            return self._send(200, "<html><title>Elemata CMS<</title><p>Management System<</p></html>")
        v = q.get("id", [""])[0]
        out = ""
        if MODE == "always" or (MODE == "vuln" and "'" in v):
            out = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                   "version for the right syntax to use near '%s' at line 1" % v)
        self._send(200, "<html><body>%s</body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
