#!/usr/bin/env python3
"""Mock of a WordPress site running the Ultimate Member plugin.

UM_MODE: vuln (flaw answers), version (old readme, flaw blocked), patched, other (not this plugin).
"""
import os
import json
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("UM_MODE", "patched")
SLUG = "ultimate-member"
VERSION = {"vuln": "2.10.0", "version": "2.10.0"}.get(MODE, "2.10.2")
HEADER = "Some Other Plugin" if MODE == "other" else "Ultimate Member"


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
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._readme()
        elif url.path == "/members/" and MODE != "other":
            self._send(200, '<div class="um um-directory um-ce234"\n data-hash="ce234" data-base-post="6">\n</div>\n'
                       '<script>var um_scripts = {"max_upload_size":"2097152","nonce":"4f54c6bf67"};</script>', "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "other" or form.get("nonce") != ["4f54c6bf67"]:
            self._send(400, "0")
            return
        found = re.match(r"or (\d+)=(\d+)#\|\$1$", form.get("search", [""])[0])
        total = 1 if MODE == "vuln" and found and found.group(1) == found.group(2) else 0
        data = {"success": True, "data": {"pagination": {"total_users": total}, "users": [], "is_search": True}}
        self._send(200, json.dumps(data, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
