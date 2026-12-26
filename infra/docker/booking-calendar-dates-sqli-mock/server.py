#!/usr/bin/env python3
"""WordPress with Booking Calendar (slug booking) for CVE-2025-14383.

BOOKING_MODE=vuln|patched. BOOKING_VARIANT: "nonce" (the calendar request requires a security token),
"other" (no plugin, every page answers), "slow" (every calendar request takes the same three seconds),
"noreadme" (the plugin readme is blocked),
"oldtitle" (security token required, readme titled "WP Booking Calendar" as in 9.9). BOOKING_BASE: directory WordPress lives in ("" or "/blog");
nothing answers outside it."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("BOOKING_MODE", "patched") == "vuln"
VARIANT = os.environ.get("BOOKING_VARIANT", "")
BASE = os.environ.get("BOOKING_BASE", "")
VERSION = "10.14.8" if VULN else "10.14.9"
README = f"""\ufeff=== Booking Calendar ===
Contributors: wpdevelop, oplugins
Requires at least: 5.3
Stable tag: {VERSION}
"""
if VARIANT == "oldtitle":
    README = README.replace("=== Booking", "=== WP Booking").replace(VERSION, "9.9" if VULN else "10.14.9")
SLEEP = re.compile(r"^2000-01-01' \) OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\d+\) AND \( '1'='1$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            self._send(200, "<html><body>Welcome</body></html>")
        elif self.path == BASE + "/wp-content/plugins/booking/readme.txt" and VARIANT != "noreadme":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(raw)
        if VARIANT == "other":
            self._send(200, "<html><body>Welcome</body></html>")
            return
        if self.path != BASE + "/wp-admin/admin-ajax.php" or form.get("action") != ["WPBC_AJX_CALENDAR_LOAD"]:
            self._send(400, "0")
            return
        if VARIANT in ("nonce", "oldtitle"):
            self._send(403, "-1")
            return
        m = SLEEP.match(form.get("calendar_request_params[dates_to_check][]", [""])[0])
        if VARIANT == "slow":
            time.sleep(3)
        elif VULN and m:
            time.sleep(int(m[1]))
        self._send(200, '{"ajx_data":{"dates":{}},"ajx_cleaned_params":{"resource_id":1},"resource_id":1}',
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
