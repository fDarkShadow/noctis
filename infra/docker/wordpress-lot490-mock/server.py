#!/usr/bin/env python3
"""WordPress plugin readme and upload storage files for the lot 490 backup / GDPR plugins.

WP_PLUGIN   plugin installed (slug), or "none".
WP_VERSION  Stable tag announced by its readme.
WP_STORAGE  "open" (web server serves the upload folder) or "denied" (403).
WP_STABLE   "trunk": the readme says "Stable tag: trunk" and gives WP_VERSION in its changelog.
WP_JOBS     "1": the Museder restore history holds a job.
WP_CATCHALL "1": every path answers 200 with the same HTML page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PLUGIN = os.environ.get("WP_PLUGIN", "none")
VERSION = os.environ.get("WP_VERSION", "1.0.0")
STORAGE = os.environ.get("WP_STORAGE", "open")
CATCHALL = os.environ.get("WP_CATCHALL") == "1"
STABLE = os.environ.get("WP_STABLE")
JOBS = os.environ.get("WP_JOBS") == "1"

NAMES = {
    "gdpr-framework": "The GDPR Framework By Data443",
    "safesnap": "SafeSnap \u2013 Verified WordPress Backup & Restore",
    "wxd-backup-lite": "WXD Backup Lite",
    "museder-restoreone": "Museder RestoreOne",
    "norvis-backup": "Norvis Backup",
}
FILES = {
    "safesnap": ("safesnap/backups/index.html", "text/html", "<!-- Silence is golden -->"),
    "museder-restoreone": ("museder-restoreone/restore-history.json", "application/json", "[]"),
    "norvis-backup": ("norvis-backup/norvis-debug.log", "text/plain",
                      "2026-12-23 15:03:36 [--------] [BOOT        ] [INFO ] lab entry\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if CATCHALL:
            self._send(200, "<!DOCTYPE html><title>Welcome</title>")
            return
        if PLUGIN in NAMES and self.path == "/wp-content/plugins/%s/readme.txt" % PLUGIN:
            readme = "=== %s ===\nStable tag: %s\n" % (NAMES[PLUGIN], STABLE or VERSION)
            if STABLE == "trunk":
                readme = "\ufeff" + readme + "\n== Change log ==\n\n= %s (2/27/2024) =\n" % VERSION
            self._send(200, readme, "text/plain")
            return
        entry = FILES.get(PLUGIN)
        if entry and self.path == "/wp-content/uploads/" + entry[0]:
            if STORAGE == "denied":
                self._send(403, "Forbidden")
            else:
                body = entry[2]
                if JOBS and PLUGIN == "museder-restoreone":
                    body = '[{"job_id":"restore-1","status":"completed"}]'
                self._send(200, body, entry[1])
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
