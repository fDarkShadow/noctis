#!/usr/bin/env python3
"""Mock for AWCM 2.2 search.php search XSS (CVE-2011-1668).

Modes (AWCM1668_MODE):
  vuln     search written back raw.
  echo     reflector: raw on search.php AND every other path also echoes the query (TN: witness).
  patched  search HTML-encoded.
AWCM1668_DIR (default /awcm): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AWCM1668_MODE", "patched")
BASE = os.environ.get("AWCM1668_DIR", "/awcm").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            self._send(200, "<html><head><title>AWCM</title></head><body><h1>AWCM</h1></body></html>")
        elif u.path == BASE + "/search.php":
            s = q.get("search", [""])[0]
            shown = s if MODE in ("vuln", "echo") else html.escape(s)
            self._send(200, f"<html><body><h2>Search results for {shown}</h2></body></html>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
