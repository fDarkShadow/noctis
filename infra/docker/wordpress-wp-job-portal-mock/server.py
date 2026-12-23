#!/usr/bin/env python3
"""WP Job Portal mock (CVE-2026-4306). MODE: vuln, patched, other, lagging (vulnerable tag, injection blocked)."""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPJOBPORTAL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/wp-job-portal/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "WP Job Portal"
            version = "2.4.9" if MODE == "patched" else "2.4.8"
            return self._send(200, "=== %s ===\nContributors: wpjobportal\nStable tag: %s\n" % (name, version))
        self._send(404, "Not found")

    def do_POST(self):
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path != "/wp-admin/admin-ajax.php" or body.get("task") != ["getNextJobs"]:
            return self._send(404, "Not found")
        try:
            radius = json.loads(base64.b64decode(body["ajaxsearch"][0]))["radius"]
        except (KeyError, ValueError):
            radius = ""
        match = re.search(r"SLEEP\((\d)\)", str(radius))
        if match and MODE in ("vuln", "other"):
            time.sleep(2 * int(match.group(1)))  # count query and list query
        self._send(500, "<p>There has been a critical error on this website.</p>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
