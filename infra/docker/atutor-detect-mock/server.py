#!/usr/bin/env python3
"""ATutor detection mock.

ATD_MODE:
  vuln     /ATutor/login.php: ATutor login page
  patched  /ATutor/login.php: generic page
  echo     every path answers 200 and reflects the path (no ATutor< marker: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("ATD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "ATutor ATutor.course.theme %s" % path
        elif path == "/ATutor/login.php" and MODE == "vuln":
            code, body = 200, "<html><head><title>ATutor</title></head><body><script src='ATutor.course.theme.js'></script><p>login</p></body></html>"
        elif path == "/ATutor/login.php":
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
