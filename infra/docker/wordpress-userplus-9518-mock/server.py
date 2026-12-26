#!/usr/bin/env python3
"""UserPlus registration privilege escalation mock (CVE-2024-9518).

USERPLUS_MODE  vuln      plugin 2.0 active: an unknown form id answers an empty JSON string
               filtered  readme served, admin-ajax.php refused (version fallback)
               php8      plugin active on PHP 8, where the registration request fails
               inactive  plugin files present, plugin not active
               catchall  answers an empty JSON string to every action
               other     another plugin serving the same paths
               patched   alias of inactive (no fixed release exists)
WP_PREFIX      directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("USERPLUS_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", powered=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if powered:
            self.send_header("X-Powered-By", powered)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == PREFIX + "/wp-content/plugins/userplus/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "User registration & user profile - UserPlus"
            self._send(200, f"\ufeff=== {title} ===\nContributors: UserPlus\n\n== Changelog ==\n= 2.0 =\n* Ui issue fixed\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path.split("?", 1)[0] != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "filtered":
            return self._send(403, "Forbidden")
        action = form.get("action", [""])[0]
        if MODE == "catchall":
            return self._send(200, '""')
        if action != "userplus_form_actions" or MODE in ("inactive", "patched", "other"):
            return self._send(400, "0")
        self._send(200, '""', powered="PHP/8.2.29" if MODE == "php8" else "PHP/7.4.33")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
