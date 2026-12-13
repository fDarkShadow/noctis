#!/usr/bin/env python3
"""Apache Tomcat < 3.3.1a NUL-character directory listing mock (CVE-2003-0042).

TOMCAT_0042_MODE:
  vuln       a URL holding a NUL byte (raw or %00) and ending .jsp answers a directory listing
  patched    404 for those URLs
  reflector  honeypot: every .jsp URL answers a listing, so the absent-path control suppresses it
  rootlist   the web root itself is a listing, so the baseline check suppresses the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOMCAT_0042_MODE", "patched")

LISTING = ("<html><head><title>Directory Listing For /</title></head><body>"
           "<h1>Directory Listing For /</h1><table><tr><td><a href=\"index.html\">index.html</a></td>"
           "<td><a href=\"WEB-INF/\">WEB-INF/</a></td></tr></table></body></html>")
HOME = "<html><head><title>Welcome</title></head><body><h1>It works</h1></body></html>"
NOT_FOUND = ("<html><head><title>Apache Tomcat/3.3 - Error Page</title></head><body>"
             "<h1>404 Not Found</h1></body></html>")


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
        # self.path is the raw request target (NUL bytes survive)
        uri = self.path.split("?", 1)[0]
        has_nul = "\x00" in uri or "%00" in uri.lower()
        if uri == "/":
            self._send(200, LISTING if MODE == "rootlist" else HOME)
        elif MODE == "reflector" and uri.endswith(".jsp"):
            self._send(200, LISTING)
        elif MODE == "vuln" and has_nul and uri.endswith(".jsp"):
            self._send(200, LISTING)
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
