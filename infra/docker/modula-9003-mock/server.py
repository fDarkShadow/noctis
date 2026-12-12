#!/usr/bin/env python3
"""Modula Image Gallery mock for CVE-2020-9003 (plugin README.txt version).

MODULA_MODE=vuln (2.2.4) | patched (2.2.5). Optional: MODULA_VERSION, MODULA_DIR (install dir, e.g. /blog),
MODULA_TITLE (readme title line, default "Modula Image Gallery"; another value mimics a different plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MODULA_MODE", "patched")
VERSION = os.environ.get("MODULA_VERSION") or ("2.2.4" if MODE == "vuln" else "2.2.5")
DIR = os.environ.get("MODULA_DIR", "").rstrip("/")
TITLE = os.environ.get("MODULA_TITLE", "Modula Image Gallery")
PLUGIN = DIR + "/wp-content/plugins/modula-best-grid-gallery/"

README = """=== %s ===
Contributors: wpseeds
Tags: backup, database backup, mysql backup
Requires at least: 3.0
Tested up to: 5.3
Stable tag: %s

Backup your WordPress database.

== Changelog ==

= %s =
* Maintenance release.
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
        if path == PLUGIN + "README.txt":
            self._send(200, README % (TITLE, VERSION, VERSION))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
