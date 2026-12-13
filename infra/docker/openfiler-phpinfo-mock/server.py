#!/usr/bin/env python3
# Mock for the Openfiler Storage Control Center with an exposed /phpinfo.html.
#
# OF_MODE
#   vuln    : /phpinfo.html serves the phpinfo() report.
#   patched : /phpinfo.html answers 404.
#   other   : not Openfiler (generic front page), phpinfo is still served.
#   any     : Openfiler front page, /phpinfo.html answers 200 with a generic page.
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OF_MODE", "patched")
FRONT = "<html><head><title>Openfiler Storage Control Center</title></head><body><h1>Openfiler Storage Control Center</h1><span>Openfiler</span></body></html>"
OTHER = "<html><head><title>Welcome</title></head><body>Welcome</body></html>"
INFO = "<html><head><title>phpinfo()</title></head><body><table><tr><td>System</td><td>Linux</td></tr><tr><td>PHP API</td><td>20041225</td></tr></table></body></html>"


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
        if path == "/":
            return self._send(200, OTHER if MODE == "other" else FRONT)
        if path == "/phpinfo.html":
            if MODE in ("vuln", "other"):
                return self._send(200, INFO)
            if MODE == "any":
                return self._send(200, OTHER)
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
