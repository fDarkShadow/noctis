#!/usr/bin/env python3
"""Advantech WebAccess detection mock.

AWD_MODE:
  vuln     /broadWeb/bwRoot.asp: page naming Advantech WebAccess with a build number
  patched  /broadWeb/bwRoot.asp: generic page
  echo     every path answers 200 and reflects the path (no product name: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("AWD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "<html><body>%s</body></html>" % path
        elif path == "/broadWeb/bwRoot.asp" and MODE == "vuln":
            code, body = 200, "<html><head><title>Advantech WebAccess</title></head><body><h1>Advantech WebAccess</h1><p>Software Build : 8.1-2016.05.19</p></body></html>"
        elif path == "/broadWeb/bwRoot.asp":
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
