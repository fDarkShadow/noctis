#!/usr/bin/env python3
"""DORG (Disc Organization System) detection mock (no CVE).

DORGD_MODE:
  vuln     /dorg/admin_panel/index.php (and /cgi-bin/ ... see DORGD_DIR) serves the admin panel page
  patched  the page is not served (404)
  echo     every path answers 200 with the page (the absent-path control must suppress it)
  partial  200 page with the title but without the product name (FP guard)
DORGD_DIR: directory holding the page in vuln mode (default /dorg; "" = web root, /scripts ...)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DORGD_MODE", "patched")
DIR = os.environ.get("DORGD_DIR", "/dorg")
PAGE = "<html><head><title>DORG 1.0 admin panel</title></head><body><a href='/'>Disc Organization System</a></body></html>"
PARTIAL = "<html><head><title>DORG 1.0 admin panel</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, PAGE
        elif path == DIR + "/admin_panel/index.php" and MODE == "vuln":
            code, body = 200, PAGE
        elif path == DIR + "/admin_panel/index.php" and MODE == "partial":
            code, body = 200, PARTIAL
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
