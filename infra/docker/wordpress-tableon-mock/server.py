#!/usr/bin/env python3
"""posts-table-filterable mock for CVE-2026-18881.
Modes (TABLEON_MODE): vuln (1.0.5.1), patched (1.0.6), other (not WordPress), noposts (vuln release, empty table), noroute (vuln, AJAX refused), stale (fixed code, old readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("TABLEON_MODE", "patched")
VERSIONS = {"vuln": "1.0.5.1", "noposts": "1.0.5.1", "noroute": "1.0.5.1", "patched": "1.0.6", "stale": "1.0.5.1", "release2": "1.4.13"}
TITLE = "TableOn - WordPress Posts Table Filterable"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in VERSIONS and self.path == "/wp-content/plugins/posts-table-filterable/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if (MODE not in ("vuln", "patched", "noposts", "stale") or self.path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["tableon_get_table_data"]):
            return self._send(400, "0")
        value = form.get("filter_data[comment_count]", [""])[0]
        empty = MODE == "noposts" or (MODE == "vuln" and value.endswith("AND 4211=4212"))
        self._send(200, '{"rows":[],"count":0}' if empty else '{"rows":[{"pid":1}],"count":1}',
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
