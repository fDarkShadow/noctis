#!/usr/bin/env python3
"""phpWebSite login page mock (no CVE).

GET /phpwebsite/index.php?module=users&action=user&command=login_page

PHPWEBSITE_DETECT_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PHPWEBSITE_DETECT_MODE", "patched")
PAGE = ('<html><head><meta name="generator" content="phpWebSite" /><title>Login</title></head>'
        '<body><input type="text" id="User_Login_Main_phpws_username" name="phpws_username" /></body></html>')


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
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/phpwebsite/index.php" and "login_page" in self.path:
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><meta name=\"generator\" content=\"phpWebSite\" /></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
