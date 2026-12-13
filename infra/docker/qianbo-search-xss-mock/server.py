#!/usr/bin/env python3
"""Qianbo Enterprise Web Site Management System Search.Asp XSS mock.

QIANBO_MODE:
  vuln     <QIANBO_DIR>/en/Search.Asp writes the decoded Keyword unencoded
  patched  the Keyword is HTML-encoded
  echo     every .asp path under <QIANBO_DIR>/en/ writes the Keyword unencoded (control must suppress)
  nohome   like vuln but the home page lacks the application markers
QIANBO_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("QIANBO_MODE", "patched")
BASE = os.environ.get("QIANBO_DIR", "").rstrip("/")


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
        p = u.path.lower()
        if p == (BASE + "/en/index.asp").lower():
            marks = "" if MODE == "nohome" else "<form name=QianboEmail></form><form name=QianboSubscribe></form>"
            self._send(200, "<html><body>Home %s</body></html>" % marks)
            return
        kw = parse_qs(u.query).get("Keyword", [""])[0]
        if MODE == "patched":
            kw = html.escape(kw)
        if p == (BASE + "/en/search.asp").lower() or (MODE == "echo" and p.startswith((BASE + "/en/").lower()) and p.endswith(".asp")):
            self._send(200, "<html><body>Results for <b>%s</b></body></html>" % kw)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
