#!/usr/bin/env python3
"""MachForm detection mock.

MFD_MODE:
  vuln     /machform/index.php: MachForm Admin Panel sign-in page
  patched  /machform/index.php: generic page
  echo     every path answers 200 and reflects the path (no title: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("MFD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "MachForm Admin Panel. Sign in below to create or edit your forms %s" % path
        elif path == "/machform/index.php" and MODE == "vuln":
            code, body = 200, "<html><head><title>MachForm Admin Panel</title></head><body><p>Sign in below to create or edit your forms</p></body></html>"
        elif path == "/machform/index.php":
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
