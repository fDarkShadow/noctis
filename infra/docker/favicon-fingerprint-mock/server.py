#!/usr/bin/env python3
"""Favicon fingerprinting mock (no CVE).

FAV_MODE
  vuln     /favicon.ico serves a known product icon (Apache Tomcat project icon)
  link     the front page links /static/site.ico (known icon); /favicon.ico is absent
  unknown  /favicon.ico serves an icon that is in no table (clean)
  patched  no favicon (404), generic front page
  html     every path answers 200 text/html (a soft-404 site): clean
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FAV_MODE", "patched")
with open("/app/tomcat.ico", "rb") as f:
    KNOWN = f.read()
UNKNOWN = b"\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x08\x00noctis-unlisted-icon"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "html":
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == "/favicon.ico":
            if MODE == "vuln":
                return self._send(200, KNOWN, "image/x-icon")
            if MODE == "unknown":
                return self._send(200, UNKNOWN, "image/x-icon")
        if path == "/static/site.ico" and MODE == "link":
            return self._send(200, KNOWN, "image/x-icon")
        if path == "/":
            head = '<link rel="shortcut icon" href="static/site.ico">' if MODE == "link" else ""
            return self._send(200, f"<html><head>{head}<title>Home</title></head><body>hello</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
