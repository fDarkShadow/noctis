#!/usr/bin/env python3
"""phpIP Management detected mock.

PHPIP_MODE:
  vuln     /phpip/login.php: phpIP Management login page
  patched  /phpip/login.php: generic page
  echo     every path answers 200 and reflects the path (no markers: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("PHPIP_MODE", "patched")
PAGE = "<html><head><TITLE>phpIP Management : Login</TITLE></head><body><form>login</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "phpIP Management : Login %s" % path
        elif path == "/phpip/login.php" and MODE == "vuln":
            code, body = 200, PAGE
        elif path == "/phpip/login.php":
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
