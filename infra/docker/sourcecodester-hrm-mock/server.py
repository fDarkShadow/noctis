#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# vuln: SourceCodester Human Resource Management System 1.0 (no fixed release exists).
# patched: another HR application.
# sub: vuln, installed under /hrm (CVE-2025-40686 reads detailview.php there).
MODE = os.environ.get("HRM_MODE", "patched")
TITLE, NAME = (("Login Page - HRM", "Human Resource Management System") if MODE in ("vuln", "sub")
               else ("Login Page - StaffDesk", "StaffDesk HR Portal"))
PAGE = ("<!DOCTYPE HTML><html><head>\n<title>" + TITLE + "</title></head><body><h1>" + NAME + "</h1>"
        "<form action=\"controller/login.php\" method=\"post\"></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "sub":
            path = path[4:] if path.startswith("/hrm/") else "/noctis-not-found"
        if path in ("/", "/index.php"):
            self._send(200, PAGE)
        elif path in ("/city.php", "/country.php", "/detailview.php"):
            self._send(302, "", {"Location": "index.php"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
