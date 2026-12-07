#!/usr/bin/env python3
"""Symantec Message Filter 6.3 Brightmail Control Center mock (CVE-2012-0300).

Modes (SMF_MODE):
  vuln       anonymous /brightmail/about.jsp answers 200 with the About page.
  patched    anonymous /brightmail/about.jsp redirects to the logon page.
  catchall   every URL under /brightmail/ answers with the About page (FP trap
             for the absent-page control).
  other      logon page of another product (product gate).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SMF_MODE", "patched")

LOGIN = ("<html><head><title>Symantec Message Filter Control Center login</title></head>"
         "<body><form action=\"/brightmail/login.do\" method=\"post\"></form></body></html>")
OTHER = "<html><head><title>Acme Mail Gateway login</title></head><body></body></html>"
ABOUT = ("<html><head><title>About</title></head><body><h1>About Symantec Message Filter</h1>"
         "<iframe src=\"/brightmail/legal.html\"></iframe></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, headers=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/brightmail/index.jsp":
            self._send(200, OTHER if MODE == "other" else LOGIN)
        elif path == "/brightmail/about.jsp" and MODE in ("vuln", "catchall"):
            self._send(200, ABOUT)
        elif path == "/brightmail/about.jsp" and MODE == "patched":
            self._send(302, "", {"Location": "/brightmail/viewLogon.do"})
        elif MODE == "catchall" and path.startswith("/brightmail/"):
            self._send(200, ABOUT)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
