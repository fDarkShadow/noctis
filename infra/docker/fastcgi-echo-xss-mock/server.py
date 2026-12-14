#!/usr/bin/env python3
"""FastCGI echo sample foo parameter XSS mock.

FCE_MODE:
  vuln     <FCE_PAGE> (default /fcgi-bin/echo) writes the decoded foo value unencoded
  patched  the values are HTML-encoded
  echo     every path under /fcgi-bin/ writes foo unencoded (control must suppress)
FCE_PAGE: path of the sample program
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FCE_MODE", "patched")
PAGE = os.environ.get("FCE_PAGE") or "/fcgi-bin/echo"
PREFIX = "/fcgi-bin/"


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
        msgs = parse_qs(u.query).get("foo", [])
        if MODE == "patched":
            msgs = [html.escape(m) for m in msgs]
        if u.path == PAGE or (MODE == "echo" and u.path.startswith(PREFIX)):
            self._send(200, "<html><body>%s</body></html>" % "".join("<input type=\"hidden\" name=\"foo\" value=\"%s\">" % m for m in msgs))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
