#!/usr/bin/env python3
# Mock for CVE-2011-2780 — Chyrp <= 2.0 includes/lib/gz.php file parameter traversal
# (reconstructed from the advisory and the OpenVAS check: the "file" value is joined to the
# blog folder after a "/themes/" prefix check, so "/themes/../includes/config.yaml.php"
# returns the PHP configuration file raw).
#
# CHYRP_MODE
#   vuln     : traversal reads files under the blog folder; absent file → empty 200.
#   patched  : gz.php rejects any ".." in file (403).
#   blanket  : prints the configuration file for every request — the control must keep it clean.
#   honeypot : prints a fake configuration for any file ENDING in config.yaml.php — the control
#              (random missing folder, same ending) must keep it clean.
# CHYRP_DIR
#   blog folder, default "/blog"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CHYRP_MODE", "patched")
DIR = os.environ.get("CHYRP_DIR", "/blog")
SCRIPT = DIR + "/includes/lib/gz.php"

CONFIG = (
    '<?php header("Status: 403"); exit("Access denied."); ?>\n'
    "---\n"
    "sql:\n"
    "  host: localhost\n"
    "  username: chyrp\n"
    "  password: NOCTIS_MOCK_SECRET\n"
    "  database: chyrp\n"
    "  prefix: ''\n"
)
FILES = {"/includes/config.yaml.php": CONFIG}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        file = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "file":
                file = v
        if MODE == "blanket":
            self._send(200, CONFIG)
            return
        if MODE == "honeypot":
            self._send(200, CONFIG if file.endswith("config.yaml.php") else "")
            return
        if MODE != "vuln":
            self._send(403, "Forbidden")
            return
        if not file.startswith("/themes/"):
            self._send(200, "")
            return
        self._send(200, FILES.get(posixpath.normpath(file), ""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
