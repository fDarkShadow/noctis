#!/usr/bin/env python3
"""Rename wp-login.php plugin (CVE-2026-93368). Modes: vuln, patched, moved (login renamed, vulnerable), slow (every reply late)."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("RENAME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/rename-wp-loginphp-to-anything-you-want/readme.txt":
            version = "2.0.2" if MODE in ("patched", "slow") else "2.0.1"
            return self._send(200, f"=== Plugin Name ===\nContributors: travispluse\nStable tag: {version}\n")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path != "/?login" or MODE == "moved":
            return self._send(404, "Not found")
        sleep = re.search(r"SLEEP\((\d+)\)", form.get("log", [""])[0])
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "vuln" and sleep:
            time.sleep(int(sleep.group(1)))
        self._send(200, "<div id='login_error'><b>ERROR:</b> Incorrect Username or Password</div>", "text/html")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
