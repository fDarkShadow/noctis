#!/usr/bin/env python3
"""Paltalk Admin Bot mock — news.php wgo parameter SQL injection.

PALTALK_MODE:
  vuln     wgo is placed in the SQL query: a 9-column UNION SELECT whose 3rd column is CONCAT(0x4e4f43544953,A*B)
           shows NOCTIS<A*B> in the page (the product is computed here).
  patched  wgo is cast to an integer: no injected value is ever shown.
  echo     honeypot printing the whole query string on every page (never a computed value).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("PALTALK_MODE", "patched")
UNION = re.compile(r"union\s+all\s+select\s+0,1,CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\),3,4,5,6,7,8", re.I)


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
            return self._send(200, "<html><body>" + unquote_plus(u.query) + "</body></html>")
        if u.path != "/news.php":
            return self._send(404, "Not Found")
        extra = ""
        if MODE == "vuln":
            m = UNION.search(parse_qs(u.query, keep_blank_values=True).get("wgo", [""])[0])
            if m:
                extra = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body><h1>News</h1><p>%s</p></body></html>" % extra)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
