#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("EE_VERSION", "1.6.6")
DIR = os.environ.get("EE_DIR", "")
PAGE = ("<html><head><title>ExpressionEngine Control Panel</title></head><body>"
        "<form method='post'>Username <input name='username'></form>"
        "<div class='footer'>Powered by ExpressionEngine&nbsp;v %s &nbsp; Build: 20090303</div>"
        "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == DIR + "/system/index.php":
            self._send(200, PAGE % VERSION)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
