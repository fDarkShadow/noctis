#!/usr/bin/env python3
"""WP Database Backup mock for CVE-2020-7241 (plugin readme.txt version).

WPDB_MODE=vuln (5.5) | patched (5.6). Optional: WPDB_VERSION, WPDB_STABLE, WPDB_OLDEST_FIRST, WPDB_DIR (install dir, e.g. /blog),
WPDB_TITLE (readme title line, default "WP Database Backup"; another value mimics a different plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPDB_MODE", "patched")
VERSION = os.environ.get("WPDB_VERSION") or ("5.5" if MODE == "vuln" else "5.6")
DIR = os.environ.get("WPDB_DIR", "").rstrip("/")
TITLE = os.environ.get("WPDB_TITLE", "WP Database Backup")
# WPDB_STABLE=trunk mimics the old readmes: no numeric tag, the version only in the changelog
# (WPDB_OLDEST_FIRST=1 lists it oldest first, as the earliest releases did).
STABLE = os.environ.get("WPDB_STABLE") or VERSION
ENTRIES = ["= %s =\n* Maintenance release." % v for v in (VERSION, "1.0.0")]
if os.environ.get("WPDB_OLDEST_FIRST"):
    ENTRIES.reverse()
CHANGELOG = "\n\n".join(ENTRIES)
PLUGIN = DIR + "/wp-content/plugins/wp-database-backup/"

README = """=== %s ===
Contributors: wpseeds
Tags: backup, database backup, mysql backup
Requires at least: 3.0
Tested up to: 5.3
Stable tag: %s

Backup your WordPress database.

== Changelog ==

%s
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
            self._send(200, README % (TITLE, STABLE, CHANGELOG))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
