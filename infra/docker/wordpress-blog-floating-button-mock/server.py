#!/usr/bin/env python3
"""Blog Floating Button readme and click log route. Modes (BFB_MODE): vuln (delays), filtered (old version, route blocked), patched, slow (old readme, fixed route, every answer slow), catchall."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BFB_MODE", "patched")
READMES = {'vuln': '=== Blog Floating Button ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.4.21\nLicense: GPLv2\n\n== Description ==\n', 'filtered': '=== Blog Floating Button ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.4.21\nLicense: GPLv2\n\n== Description ==\n', 'patched': '=== Blog Floating Button ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.4.22\nLicense: GPLv2\n\n== Description ==\n', 'slow': '=== Blog Floating Button ===\nContributors: noctis\nRequires at least: 5.0\nStable tag: 1.4.21\nLicense: GPLv2\n\n== Description ==\n'}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html><title>Home</title><body>Stable tag: 1.0.0</body></html>")
        if self.path.split("?")[0] == "/wp-content/plugins/blog-floating-button/readme.txt" and MODE in READMES:
            return self._send(200, READMES[MODE], "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if MODE == "slow":
            time.sleep(1.5)
        if self.path != "/index.php?rest_route=/bfb/api/bfb_write_log" or form.get("bfb_db_action") != ["bfb_tracking_click"]:
            return self._send(404, "Not found")
        if MODE == "vuln":
            for key in form:
                m = re.fullmatch(r"data\[post_id`\) SELECT 1 FROM DUAL WHERE SLEEP\((\d)\) -- \]", key)
                if m:
                    time.sleep(int(m.group(1)))
        self._send(200, "null", "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
