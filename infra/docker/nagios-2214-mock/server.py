#!/usr/bin/env python3
"""Nagios status.cgi servicegroup grid information disclosure mock (CVE-2013-2214).

NG2214_MODE:
  vuln     <dir>/cgi-bin/status.cgi?servicegroup=all&style=grid lists the groups
  patched  the page says the user has no permission to view the requested hosts
NG2214_DIR: Nagios folder, default "/nagios"; other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NG2214_MODE", "patched")
DIR = os.environ.get("NG2214_DIR", "/nagios").rstrip("/")
REPORT = ("<html><body><h1>Current Network Status</h1><h2>Status Grid For All Service Groups</h2>"
          "<table><tr><td>web-01</td></tr></table></body></html>")
NOPERM = ("<html><body><h1>Current Network Status</h1><h2>Status Grid For All Service Groups</h2>"
          "<p>It appears as though you do not have permission to view information for any of the hosts "
          "you requested...</p></body></html>")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path == DIR + "/cgi-bin/status.cgi":
            if MODE == "vuln" and params.get("style") == "grid":
                self._send(200, REPORT, "text/html")
            else:
                self._send(200, NOPERM, "text/html")
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
