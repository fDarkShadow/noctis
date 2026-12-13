#!/usr/bin/env python3
"""Mock for the WordPress Safe Search plugin v1 XSS (CVE-2010-4518).

Modes (WPSS_MODE):
  vuln     v1 written back raw.
  echo     reflector: raw on the plugin file AND every other path echoes the query (TN: witness).
  patched  v1 HTML-encoded.
WPSS_DIR (default ""): WordPress install directory.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPSS_MODE", "patched")
BASE = os.environ.get("WPSS_DIR", "").rstrip("/")
FILE = BASE + "/wp-content/plugins/wp-safe-search/wp-safe-search-jx.php"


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
        if u.path == FILE:
            v = q.get("v1", [""])[0]
            shown = v if MODE in ("vuln", "echo") else html.escape(v)
            self._send(200, f"<div class='safe-search'>{shown}</div>")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
