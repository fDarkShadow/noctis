#!/usr/bin/env python3
<<<<<<< HEAD
# Mock of SourceCodester Human Resource Management System 1.0 (CVE-2025-40686), served under /hrm.
# HRM_MODE: vuln | root (installed at the web root) | patched (no detailview.php) | other (another application)
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("HRM_MODE", "patched")
=======
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# vuln: SourceCodester Human Resource Management System 1.0 (no fixed release exists).
# patched: another HR application.
MODE = os.environ.get("HRM_MODE", "patched")
TITLE, NAME = (("Login Page - HRM", "Human Resource Management System") if MODE == "vuln"
               else ("Login Page - StaffDesk", "StaffDesk HR Portal"))
PAGE = ("<!DOCTYPE HTML><html><head>\n<title>" + TITLE + "</title></head><body><h1>" + NAME + "</h1>"
        "<form action=\"controller/login.php\" method=\"post\"></form></body></html>")
>>>>>>> origin/main


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

<<<<<<< HEAD
    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
=======
    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
>>>>>>> origin/main
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
<<<<<<< HEAD
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        base = "" if MODE == "root" else "/hrm"
        if url.path == base + "/index.php":
            if MODE == "other":
                return self._send(200, "<html><head><title>Login Page - HRM</title></head><body><h1>Payroll</h1></body></html>")
            return self._send(200, "<html><head><title>Login Page - HRM</title></head><body><h1>Human Resource Management System</h1></body></html>")
        if url.path == base + "/detailview.php" and MODE != "patched":
            return self._send(302, "", [("Location", "index.php")])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
=======
        path = urlsplit(self.path).path
        if path in ("/", "/index.php"):
            self._send(200, PAGE)
        elif path in ("/city.php", "/country.php"):
            self._send(302, "", {"Location": "index.php"})
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
>>>>>>> origin/main
