#!/usr/bin/env python3
"""OpenWGA Content Manager contentstore.int.html mock — User-Agent reflected unescaped.

OWGA_MODE
  vuln     the User-Agent header is written into the page unescaped
  patched  the User-Agent header is HTML-escaped
  other    vulnerable reflection but a different server (no OpenWGA banner)
OWGA_DIR (default "") is the directory OpenWGA is served under.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OWGA_MODE", "patched")
DIR = os.environ.get("OWGA_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def version_string(self):
        return "nginx" if MODE == "other" else "OpenWGA Server 7.1"

    def sys_version_string(self):
        return ""

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/plugin-contentmanager/html/contentstore.int.html":
            return self._send(404, "Not found")
        ua = self.headers.get("User-Agent") or ""
        shown = ua if MODE in ("vuln", "other") else html.escape(ua)
        self._send(200, "<html><body>Content store. Client: %s</body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
