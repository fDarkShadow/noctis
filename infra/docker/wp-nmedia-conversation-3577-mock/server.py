#!/usr/bin/env python3
"""Nmedia Member Conversation mock for CVE-2012-3577 (readme.txt version + doupload.php).

NMC_MODE=vuln (1.35.0) | patched (1.4). Optional: NMC_VERSION, NMC_DIR (install dir, e.g. /blog),
NMC_UPLOAD=0 (doupload.php removed -> 404).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NMC_MODE", "patched")
VERSION = os.environ.get("NMC_VERSION") or ("1.35.0" if MODE == "vuln" else "1.4")
DIR = os.environ.get("NMC_DIR", "").rstrip("/")
UPLOAD = os.environ.get("NMC_UPLOAD", "1") != "0"
PLUGIN = DIR + "/wp-content/plugins/wordpress-member-private-conversation/"

README = """=== Member Conversation ===
Contributors: nmedia
Tags: conversation, private messages, members
Requires at least: 3.0
Tested up to: 3.4
Stable tag: %s

Private conversation between members.
"""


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
        path = self.path.split("?")[0]
        if path == PLUGIN + "readme.txt":
            self._send(200, README % VERSION)
        elif path == PLUGIN + "doupload.php" and UPLOAD:
            self._send(200, "")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
