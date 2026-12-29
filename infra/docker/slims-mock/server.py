#!/usr/bin/env python3
"""SLiMS profile page mock (CVE-2025-65233).

SLIMS_MODE
  vuln     PATH_INFO reaches the asset addresses unencoded (before 9.6.0)
  patched  quotes and tags are stripped from it (9.6.0)
  echo     not SLiMS: every path is echoed back unencoded
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SLIMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            return self._send(200, '<html><body><link href="' + path.rsplit("/", 1)[0] + '/js/a.css">' + path + "</body></html>")
        if not path.startswith("/index.php"):
            return self._send(404, "Not found")
        if MODE != "vuln":
            path = re.sub(r"<[^>]*>", "", path.replace('"', "").replace("'", ""))
        base = path.rsplit("/", 1)[0] + "/" if path.count("/") > 1 else "/"
        self._send(200, '<html><head><meta name="generator" content="SLiMS 9 (Bulian)">'
                        '<link href="' + base + 'js/toastr/toastr.min.css" rel="stylesheet"></head><body>Profile</body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
