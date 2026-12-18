#!/usr/bin/env python3
"""robots.txt present mock (no CVE).

GET /robots.txt | /robot.txt

ROB_MODE
  vuln     /robots.txt returns robots directives as text/plain
  patched  no robots file (404)
  echo     honeypot: every path returns the robots text
  partial  200 text/plain page without any robots directive (FP guard)
  html     robots text served as text/html (not reported)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ROB_MODE", "patched")
ROBOTS = "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nSitemap: http://www.example.test/sitemap.xml\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ROBOTS)
        if path != "/robots.txt":
            return self._send(404, "Not found", "text/html")
        if MODE == "vuln":
            return self._send(200, ROBOTS)
        if MODE == "html":
            return self._send(200, ROBOTS, "text/html")
        if MODE == "partial":
            return self._send(200, "Hello world\n")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
