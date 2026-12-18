#!/usr/bin/env python3
"""3CX Phone System management console mock.

TCX_MODE:
  vuln     /: login page with the management console title; /public/app.js carries the version
  patched  /: generic page without the title
  echo     every path answers 200 and reflects the path (no title: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TCX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ct = "text/html"
        if MODE == "echo":
            code, body = 200, "3CX Phone System Management Console %s" % self.path
        elif self.path in ("/", "/index.html") and MODE == "vuln":
            code, body = 200, "<html><head><title>3CX Phone System Management Console</title></head><body></body></html>"
        elif self.path == "/public/app.js" and MODE == "vuln":
            code, body, ct = 200, 'var a=["version","20.0.1.1024"];', "application/javascript"
        elif self.path in ("/", "/index.html"):
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
        else:
            code, body, ct = 404, "Not found", "text/plain"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
