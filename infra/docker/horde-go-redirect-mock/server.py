#!/usr/bin/env python3
"""Horde Webmail mock — util/go.php open redirect.

HORDEGO_MODE:
  vuln     /horde/util/go.php?url=X answers 200 with "Refresh: 0; URL=X"
  patched  go.php only follows addresses of the local site: an external url answers a plain 200 page
  echo     honeypot: every path answers 200 with a Refresh header built from the url parameter
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HORDEGO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        url = parse_qs(u.query, keep_blank_values=True).get("url", [""])[0]
        if MODE == "echo" and url:
            return self._send(200, "<html></html>", {"Refresh": "0; URL=" + url})
        if u.path == "/horde/util/go.php":
            if MODE == "vuln" and url:
                return self._send(200, "<html><body>Redirecting...</body></html>", {"Refresh": "0; URL=" + url})
            return self._send(200, "<html><body>Horde</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
