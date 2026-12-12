#!/usr/bin/env python3
"""ASP-DEv XM Forums credit-link mock (CVE-2005-1008).

XMF_MODE: vuln -> default.asp shows "ASP-DEv XM Forums RC 3"; patched -> shows "RC 4" (a fixed release); echo -> every path
          answers 200 with a generic page
XMF_DIR:  install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XMF_MODE", "patched")
DIR = os.environ.get("XMF_DIR", "").rstrip("/")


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
            self._send(200, "<html><body>Welcome. Powered by something else.</body></html>")
        elif path == DIR + "/default.asp":
            rc = "3" if MODE == "vuln" else "4"
            self._send(200, '<html><body><a href="http://www.asp-dev.com">Powered by ASP-DEv XM Forums RC %s</a></body></html>' % rc)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
