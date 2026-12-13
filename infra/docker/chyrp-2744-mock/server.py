#!/usr/bin/env python3
"""Chyrp <= 2.1 action parameter local file inclusion mock (CVE-2011-2744).

Reconstructed from Chyrp 2.1 index.php: when no controller handles the action, a feather pages file
<feather>/pages/<action>.php is checked with file_exists() and required. "../../../includes/config.yaml"
therefore requires includes/config.yaml.php, which runs `header("Status: 403"); exit("Access denied.");`.

CHYRP2744_MODE:
  vuln     the traversal reaches includes/config.yaml.php (403 "Access denied."), other absent files give the 404 theme page
  patched  the action is validated: every traversal gives the 404 theme page
  echo     honeypot: every index.php request answers 403 "Access denied."
CHYRP2744_DIR: blog folder, default "/blog"; every other path answers 404.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CHYRP2744_MODE", "patched")
DIR = os.environ.get("CHYRP2744_DIR", "/blog")
NOTFOUND = "<html><head><title>404</title></head><body><h1>Page not found</h1></body></html>"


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
        parts = urlsplit(self.path)
        if parts.path != DIR + "/index.php":
            return self._send(404, NOTFOUND)
        if MODE == "echo":
            return self._send(403, "Access denied.")
        action = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "action":
                action = v
        if MODE == "vuln":
            target = posixpath.normpath("/feathers/text/pages/" + action + ".php")
            if target == "/includes/config.yaml.php":
                return self._send(403, "Access denied.")
        self._send(404, NOTFOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
