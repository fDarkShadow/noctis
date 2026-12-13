#!/usr/bin/env python3
"""ManageEngine ADSelfService Plus EmployeeSearch.cc searchString XSS mock (CVE-2011-5105).

ME5105_MODE:
  vuln     EmployeeSearch.cc prints searchString unencoded inside a script string
  patched  searchString is HTML-encoded
  echo     honeypot: EmployeeSearch.cc prints every query value unencoded (the witness must suppress it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ME5105_MODE", "patched")
TITLE = "<title>ManageEngine - ADSelfService Plus</title>"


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
        if parts.path != "/EmployeeSearch.cc":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><head>%s</head><body>%s</body></html>" % (TITLE, " ".join(params.values())))
            return
        s = params.get("searchString", "")
        if MODE != "vuln":
            s = html.escape(s)
        self._send(200, "<html><head>%s</head><body><script>var q = \"%s\";</script></body></html>" % (TITLE, s))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
