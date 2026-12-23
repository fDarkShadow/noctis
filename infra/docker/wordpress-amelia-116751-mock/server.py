#!/usr/bin/env python3
"""Amelia events API (CVE-2026-116751). Modes: vuln (Lite 2.4.12, the sleep is obeyed), patched (Lite 2.4.13),
noreadme (injectable, no readme), blocked (2.4.12 announced, not injectable), pro (9.9.1 announced, not
injectable), oldpro (3.9.0, outside the range), other (another plugin answering nothing)."""
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("AMELIA116751_MODE", "patched")
SLEEP = re.compile(r"^tag\[\) OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\d+\)=2-- -\]$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/ameliabooking/readme.txt":
            if MODE in ("noreadme", "other"):
                return self._send(404, "Not found")
            version = {"patched": "2.4.13", "pro": "9.9.1", "oldpro": "3.9.0"}.get(MODE, "2.4.12")
            return self._send(200, "=== Booking for Appointments and Events Calendar - Amelia ===\nStable tag: %s\n"
                              % version)
        query = parse_qs(url.query)
        if url.path != "/wp-admin/admin-ajax.php" or MODE == "other" or query.get("call") != ["/events"]:
            return self._send(400, "0")
        if MODE in ("vuln", "noreadme"):
            for key in query:
                match = SLEEP.search(key)
                if match:
                    time.sleep(2 * int(match.group(1)))  # the subquery runs twice
        self._send(200, '{"message":"Successfully retrieved events","data":{"events":[]}}', "application/json")



if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
