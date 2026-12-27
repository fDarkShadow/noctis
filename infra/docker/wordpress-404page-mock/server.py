#!/usr/bin/env python3
"""Smart Custom 404 Error Page (404page) mock for CVE-2024-9204.

WP404_MODE
  vuln       11.4.7, the 404 page prints the request address unescaped
  subdir     same, WordPress installed under /blog
  silent     11.4.7, the 404 page does not print the address
  patched    11.4.8, the address is printed without angle brackets
  themeecho  11.4.8 site whose theme prints the address unescaped
  dropprobe  11.4.7, the connection of the 404 request is closed without a reply
  other      another plugin under the same path, unescaped address
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WP404_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "11.4.8" if MODE in ("patched", "themeecho") else "11.4.7"
TITLE = "Some Other Plugin" if MODE == "other" else "Smart Custom 404 Error Page"
README = f"=== {TITLE} ===\nContributors: noctis\nStable tag: {VERSION}\n\nSample plugin readme.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/plugins/404page/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path == PREFIX + "/" and "p=999999999" in url.query:
            if MODE == "dropprobe":
                self.close_connection = True
                return
            shown = unquote(self.path).replace("&", "&#038;")
            if MODE == "silent":
                shown = ""
            elif MODE == "patched":
                shown = shown.replace("<", "").replace(">", "")
            return self._send(404, f"<html><body><p>Not found: http://example.test{shown}</p></body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
