#!/usr/bin/env python3
"""WordPress plugin readme mock: Activity Log, WP Activity Log, Ninja Forms, Subscribe2 and
Frontend Admin (CVE-2024-10788, 10793, 11052, 11582, 11720).

LOT5010_MODE: vuln, patched or other (an old release of an unrelated plugin answers on every slug).
LOT5010_PREFIX: sub-directory WordPress is installed in.
LOT5010_README: file name of the readme (some old releases ship ReadMe.txt).
LOT5010_OLD_TITLE: set to use the plugin's former readme title.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LOT5010_MODE", "patched")
PREFIX = os.environ.get("LOT5010_PREFIX", "")
README = os.environ.get("LOT5010_README", "readme.txt")
# former readme titles
OLD_TITLES = {"subscribe2": "Subscribe2", "aryo-activity-log": "ARYO Activity Log"}
# slug: (readme title, last vulnerable release, fixed release)
PLUGINS = {
    "aryo-activity-log": ("Activity Log - Monitor & Record User Changes", "2.11.1", "2.11.2"),
    "wp-security-audit-log": ("WP Activity Log", "5.2.1", "5.2.2"),
    "ninja-forms": ("Ninja Forms - The Contact Form Builder That Grows With You", "3.8.19", "3.8.20"),
    "subscribe2": ("Subscribe2 - Form, Email Subscribers & Newsletters", "10.43", "10.44"),
    "acf-frontend-form-element": ("Frontend Admin by DynamiApps", "3.24.5", "3.25.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = re.fullmatch(re.escape(PREFIX) + r"/wp-content/plugins/([a-z0-9-]+)/" + re.escape(README), self.path)
        if not m or m.group(1) not in PLUGINS:
            return self._send(404, "Not found")
        title, old, new = PLUGINS[m.group(1)]
        if os.environ.get("LOT5010_OLD_TITLE"):
            title = OLD_TITLES.get(m.group(1), title)
        if MODE == "other":
            title, v = "Hello Dolly", "1.0"
        else:
            v = new if MODE == "patched" else old
        self._send(200, f"=== {title} ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
