#!/usr/bin/env python3
"""Mock of a WordPress site running the yawave plugin.

YAWAVE_MODE: vuln (flaw answers), version (old readme, flaw blocked), patched, other (not this plugin).
"""
import os
import json
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("YAWAVE_MODE", "patched")
SLUG = "yawave"
VERSION = {"vuln": "2.9.1", "version": "2.9.1"}.get(MODE, "2.9.2")
HEADER = "Some Other Plugin" if MODE == "other" else "yawave"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        self._send(200, f"=== {HEADER} ===\nContributors: x\nStable tag: {VERSION}\n\n== Description ==\n")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._readme()
        elif url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["js_liveblog_update"] and MODE != "other":
            lbid = query.get("lbid", [""])[0]
            found = re.search(r"UNION SELECT (\d+)\*(\d+)", lbid)
            count = int(found.group(1)) * int(found.group(2)) if MODE == "vuln" and found else 0
            echo = lbid if MODE == "vuln" else "0"
            self._send(200, json.dumps({"debugme": "a.id = " + echo, "count_all_posts": str(count)}, separators=(",", ":")), "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
