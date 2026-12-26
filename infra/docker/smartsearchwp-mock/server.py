#!/usr/bin/env python3
"""SmartSearch WP (slug smartsearchwp) readme mock (CVE-2024-6847).

SMARTSEARCHWP_MODE:
  vuln     plugin readme 2.4.4
  patched  plugin readme 2.4.5
  other    another plugin's readme (older version number) under the same path
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SMARTSEARCHWP_MODE", "patched")
VERSION = "2.4.5" if MODE == "patched" else "2.4.4"
AUTHOR = "someoneelse" if MODE == "other" else "webdigit"
README = ("=== Chatbot with ChatGPT Wordpress ===\nContributors: %s\nStable tag: %s\n\n"
          "== Changelog ==\n\n= %s =\n* Release\n") % (AUTHOR, VERSION, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/smartsearchwp/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
