#!/usr/bin/env python3
"""BlackStratus LOGStorm detection mock.

BLD_MODE:
  vuln     /tvs/Start.do: administration page titled "BlackStratus LOGStorm v4.5.1 - ..."
  patched  /tvs/Start.do: generic page
  half     /tvs/Start.do: title only, no "Appliance Administration" heading (must stay clean)
  echo     every path answers 200 and reflects the path (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("BLD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "<html><body>%s</body></html>" % path
        elif path == "/tvs/Start.do" and MODE == "vuln":
            code, body = 200, ("<html><head><title>BlackStratus LOGStorm v4.5.1 - Login</title></head>"
                               "<body><h1>Appliance Administration</h1></body></html>")
        elif path == "/tvs/Start.do" and MODE == "half":
            code, body = 200, "<html><head><title>BlackStratus LOGStorm v4.5.1 - Login</title></head><body>Hello</body></html>"
        elif path == "/tvs/Start.do":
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
