#!/usr/bin/env python3
# Mock for CVE-2001-1013 — Apache mod_userdir account enumeration (/~user).
#
# APACHE_MODE
#   vuln     : /~root -> 403, any other /~name -> 404.
#   patched  : every /~name -> 404 (UserDir disabled).
#   allforbidden: every /~name -> 403 (clean: no difference to exploit).
#   catchall : every path -> 200 (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "Apache/1.3.20 (Unix)"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=iso-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, b"<html><body>hello</body></html>")
        elif path.startswith("/~"):
            if MODE == "allforbidden" or (MODE == "vuln" and path == "/~root"):
                self._send(403, b"<html><body><h1>Forbidden</h1></body></html>")
            else:
                self._send(404, b"<html><body><h1>Not Found</h1></body></html>")
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
