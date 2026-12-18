#!/usr/bin/env python3
"""Alt-N MDaemon detection mock.

MDD_MODE:
  vuln     /: WorldClient landing page naming MDaemon Webmail
  patched  /: generic page
  echo     every path answers 200 and reflects the path (no WorldClient.dll: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("MDD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "MDaemon Webmail %s" % path
        elif path == "/" and MODE == "vuln":
            code, body = 200, ("<html><head><title>MDaemon Webmail</title>"
                               "<a href=\"/WorldClient.dll\">login</a><script src=\"/app.js?v=23.5.1\"></script></head><body>Sign in</body></html>")
        elif path == "/":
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
