#!/usr/bin/env python3
# Mock for the DB4Web debug page used as a TCP relay: GET /DB4Web/<host>:<port>/test.
#
# DB4WEB_MODE
#   vuln     : the debug page prints the connection result and "callmethodbinary_2 failed".
#   patched  : /DB4Web/ answers 404.
#   echo     : every path prints its own URL back (reflector), with no DB4Web error text.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DB4WEB_MODE", "patched")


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
        if MODE == "echo":
            return self._send(200, "<html><body>%s connect() ok</body></html>" % self.path)
        m = re.match(r"^/DB4Web/([^/:]+):(\d+)/test$", self.path)
        if MODE == "vuln" and m:
            return self._send(200, "<html><body>connect() failed: Connection refused<br>callmethodbinary_2 failed</body></html>")
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
