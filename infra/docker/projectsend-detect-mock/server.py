#!/usr/bin/env python3
"""ProjectSend web interface detection mock (no CVE).

PSD_MODE
  vuln     /index.php serves the login page
  install  /index.php redirects to /install/make-config.php, which serves the installer
  subdir   only /ProjectSend/index.php serves the login page (the web root answers 404)
  partial  /index.php is a 200 page with only the footer (FP guard)
  patched  nothing is served
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PSD_MODE", "patched")
LOGIN = (
    "<html><head><title>Log in &raquo; ProjectSend</title></head><body><form><label for=\"username\">Username</label>"
    "<input name=\"username\"><label for=\"password\">Password</label><input type=\"password\" name=\"password\"></form>"
    "<title>Log in</title><footer><a>Provided by <a href=\"https://www.projectsend.org/\">ProjectSend</a>. Free software</a></footer></body></html>"
)
INSTALL = "<html><head>\n<title>Install &raquo; ProjectSend</title>\n</head><body>Configuration file</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "vuln" and path == "/index.php":
            return self._send(200, LOGIN)
        if MODE == "install":
            if path == "/index.php":
                return self._send(302, "", [("Location", "install/make-config.php")])
            if path == "/install/make-config.php":
                return self._send(200, INSTALL)
        if MODE == "subdir" and path == "/ProjectSend/index.php":
            return self._send(200, LOGIN)
        if MODE == "partial" and path == "/index.php":
            return self._send(200, "<html><body>Provided by ProjectSend. Free software</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
