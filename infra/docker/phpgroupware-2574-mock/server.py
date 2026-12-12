#!/usr/bin/env python3
"""phpGroupWare phpsysinfo hook mock (CVE-2004-2574).

PGW_MODE:
  vuln     <dir>/phpsysinfo/inc/hook_admin.inc.php answers a PHP fatal error naming the server path
  patched  the file is gone (404)
  echo     honeypot: every path answers the fatal error
PGW_DIR: install folder, default "/phpgroupware"; other paths answer 404 (echo answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PGW_MODE", "patched")
DIR = os.environ.get("PGW_DIR", "/phpgroupware").rstrip("/")
FATAL = ("<br />\n<b>Fatal error</b>:  Call to undefined function:  lang() in "
         "<b>/var/www/phpgroupware/phpsysinfo/inc/hook_admin.inc.php</b> on line <b>12</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo" or (MODE == "vuln" and path == DIR + "/phpsysinfo/inc/hook_admin.inc.php"):
            self._send(200, FATAL)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
