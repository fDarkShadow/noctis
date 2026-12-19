#!/usr/bin/env python3
"""Jenkins detection mock (no CVE).

JKD_MODE:
  vuln     <dir>/ answers 403 with an X-Jenkins version header (anonymous access denied, like a real controller)
  title    <dir>/ answers 200 with the "Dashboard [Jenkins]" page and no header
  patched  an ordinary web page without any Jenkins marker
JKD_DIR: install folder, default "" (web root); other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JKD_MODE", "patched")
DIR = os.environ.get("JKD_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != DIR + "/":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif MODE == "vuln":
            self._send(403, "<html><body>Authentication required</body></html>",
                       {"X-Jenkins": "2.426.1", "X-Hudson": "1.395"})
        elif MODE == "title":
            self._send(200, "<html><head><title>Dashboard [Jenkins]</title></head>"
                            "<body><a href='http://jenkins.io/'>Jenkins ver. 2.401.3</a></body></html>")
        else:
            self._send(200, "<html><head><title>Welcome</title></head><body>An ordinary site</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
