#!/usr/bin/env python3
"""Parallels Plesk Sitebuilder wizard mock.

SITEBUILDER4155_MODE:
  vuln     /Wizard/Default.aspx serves the wizard without a session
  patched  /Wizard/Default.aspx redirects to the login page (the login page has no wizard menu)
  echo     honeypot: every path answers 200 with a generic page that carries the Parallels notice only
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SITEBUILDER4155_MODE", "patched")

WIZARD = ("<html><body><div class=\"menu\"><a>x</a><span>>Design</span><span>>Pages</span>"
          "<span>>Publish</span><span>>Apply changes?</span></div>"
          "<div>Copyright 2012 Parallels IP Holdings</div></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            self._send(200, "<html><body>Copyright 2012 Parallels</body></html>")
        elif path == "/Wizard/Default.aspx":
            if MODE == "vuln":
                self._send(200, WIZARD)
            else:
                self._send(302, "", [("Location", "/Login.aspx")])
        elif path == "/Login.aspx":
            self._send(200, "<html><body>Sign in<div>Copyright 2012 Parallels IP Holdings</div></body></html>")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
