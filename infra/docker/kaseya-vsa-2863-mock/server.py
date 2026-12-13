#!/usr/bin/env python3
"""Kaseya VSA inc/supportLoad.asp urlToLoad open redirect mock (CVE-2015-2863).

KASEYA2863_MODE:
  vuln     supportLoad.asp answers a Please wait page that sets location to urlToLoad
  patched  urlToLoad must be a relative path inside the host; anything else is ignored
  echo     honeypot: every path answers a page that sets location to every query value
KASEYA2863_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("KASEYA2863_MODE", "patched")
DIR = os.environ.get("KASEYA2863_DIR", "")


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

    def _page(self, target):
        return ("<html><body><p>Please wait ...</p><script>window.location.href = '%s';</script></body></html>" % target)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, self._page(" ".join(params.values())) + "Please wait")
        elif parts.path == DIR + "/inc/supportLoad.asp":
            target = params.get("urlToLoad", "")
            if MODE != "vuln" and not target.startswith("/"):
                target = "/"
            self._send(200, self._page(target))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
