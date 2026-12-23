#!/usr/bin/env python3
"""LatePoint booking step and readme (CVE-2026-96662). LP_VARIANT: hidden (no readme), readme-only (admin-ajax closed), slow (every booking request is slow), spike (one delayed request only is slow), other (another product)."""
import os
import re
import time
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("LP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LP_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode(errors="replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/latepoint/readme.txt" and VARIANT != "hidden":
            name = "Another Calendar" if VARIANT == "other" else "Appointment Booking Plugin - LatePoint"
            ver = "5.7.2" if VULN else "5.7.3"
            return self._send(200, f"=== {name} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} - September 2026 =\n* Fixes\n")
        self._send(404, "Not found")

    spikes = 0

    def do_POST(self):
        params = dict(parse_qsl(self._body(), keep_blank_values=True))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or params.get("route_name") != "steps__load_step":
            return self._send(404, "Not found")
        if VARIANT in ("readme-only", "other"):
            return self._send(400, "0")
        delay = 0
        for key in params:
            m = re.match(r"params\[booking\]\[service_id\]\[OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)q\)\) -- a\]", key)
            if m and VULN:
                delay = int(m.group(1)) * 2  # LatePoint runs the query twice
        if VARIANT == "slow":
            delay = 3
        if VARIANT == "spike" and delay == 0 and any("SLEEP(2)" in k for k in params):
            self.__class__.spikes += 1
            delay = 4 if self.__class__.spikes == 1 else 0
        time.sleep(delay)
        self._send(200, json.dumps({"status": "success", "message": "<div></div>", "step_code": "booking__datepicker"}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
