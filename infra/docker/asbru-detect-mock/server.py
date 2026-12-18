#!/usr/bin/env python3
"""Asbru WCM detection mock.

ASD_MODE:
  vuln     /asbru/index.jsp: Asbru Web Content Management landing page
  patched  /asbru/index.jsp: generic page
  echo     every path answers 200 and reflects the path (no vendor link: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("ASD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, ">Asbru Web Content Management Login< %s" % path
        elif path == "/asbru/index.jsp" and MODE == "vuln":
            code, body = 200, ("<html><body><h1>Asbru Web Content Management Login</h1>"
                               "<a href=\"http://www.asbrusoft.com\">asbrusoft</a></body></html>")
        elif path == "/asbru/index.jsp":
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
