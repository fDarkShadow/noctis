#!/usr/bin/env python3
"""Clockinator Lite (clockify-lite) deletion action mock (CVE-2026-124815).

CLOCKIFY_MODE  vuln     1.0.9: anonymous deletion action, SLEEP(n) in the table name costs n seconds
               nosleep  1.0.9 behind a filter: anonymous action, the table name never delays
               slow     every answer takes 9 s, injected or not
               patched  1.1.0: the action is not registered for anonymous users (400 "0")
The employee lookup of the administration panel (CVE-2025-31777) answers 403 "-1" (token check)
in every mode but patched.
The plugin readme is not served, so only the active check can report. Nothing is ever deleted.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CLOCKIFY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if MODE != "patched" and form.get("action") == ["btcl_fetch_employees"]:
            return self._send(403, "-1", "text/html")
        if MODE == "patched" or form.get("action") != ["btcl_delete_departments"]:
            return self._send(400, "0", "text/html")
        m = re.search(r"SLEEP\((\d+)\)", form.get("table", [""])[0])
        if MODE == "slow":
            time.sleep(9)
        elif MODE == "vuln" and m:
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, '{"status":"error","message":"Data not deleted successfully."}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
