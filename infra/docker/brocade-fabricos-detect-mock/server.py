#!/usr/bin/env python3
"""Brocade Fabric OS Web Tools mock (no CVE).

GET /, /switchExplorer_installed.html, /switchExplorer.html, /LoginApplet.html

BFD_MODE
  vuln     302 to switchExplorer.html and launcher pages naming com.brocade.web
  patched  404 everywhere
  partial  302 to switchExplorer.html but launcher pages without the applet classes (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BFD_MODE", "patched")
PAGES = {
    "/switchExplorer_installed.html": '<jnlp><application-desc main-class="com.brocade.web.WebTools"/><vendor>v8.2.1c</vendor></jnlp>',
    "/switchExplorer.html": '<html><applet CODE="com.brocade.web.Explorer"></applet></html>',
    "/LoginApplet.html": '<html><applet CODE="com.brocade.web.Login"></applet></html>',
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE in ("vuln", "partial"):
            if path == "/":
                return self._send(302, "", [("Location", "/switchExplorer.html")])
            if path in PAGES:
                if MODE == "vuln":
                    return self._send(200, PAGES[path])
                return self._send(200, "<html><body>Welcome</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
