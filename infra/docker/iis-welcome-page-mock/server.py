#!/usr/bin/env python3
"""Microsoft IIS default welcome page mock (no CVE).

GET /

IISWELCOME_MODE
  vuln     the IIS 7 stock welcome page
  iis4     the IIS 4.0 option pack welcome page
  construct the "Under Construction" stock page
  patched  a custom site page
  partial  IIS7 title without the welcome image (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IISWELCOME_MODE", "patched")
PAGES = {
    "vuln": '<html><head><title>IIS7</title></head><body><div id="header"><h1>Welcome</h1>'
            '<img src="welcome.png" alt="IIS7" width="571" height="411" /></div></body></html>',
    "iis4": "<html><head><title>Welcome to IIS 4.0</title></head><body>Microsoft Windows NT 4.0 Option Pack"
            "</body></html>",
    "construct": "<html><head><title id=titletext>Under Construction</title></head><body>The site you were trying "
                 "to reach does not currently have a default page.</body></html>",
    "partial": "<html><head><title>IIS7</title></head><body>Intranet portal</body></html>",
    "patched": "<html><head><title>Acme corporate site</title></head><body>Welcome to Acme</body></html>",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split("?")[0] != "/":
            body, code = b"Not found", 404
        else:
            body, code = PAGES.get(MODE, PAGES["patched"]).encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
