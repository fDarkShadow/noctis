#!/usr/bin/env python3
"""VikRentCar mock (CVE-2024-39653): plugin readme and public price page.

VIKRENTCAR_MODE = vuln | patched | nocar (vulnerable readme, no car) | norun (vulnerable readme,
injection neutralised) | slow (every price page takes 5 s, no injection).
VIKRENTCAR_PREFIX is the sub-directory WordPress is installed in.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("VIKRENTCAR_MODE", "patched")
VERSION = "1.4.1" if MODE == "patched" else "1.4.0"
CAR_ID = "3"
PREFIX = os.environ.get("VIKRENTCAR_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/vikrentcar/readme.txt":
            return self._send(200, "=== VikRentCar Car Rental Management System ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path == PREFIX + "/" and q.get("option") == ["com_vikrentcar"] and q.get("task") == ["showprc"]:
            if MODE == "nocar" or q.get("caropt") != [CAR_ID]:
                return self._send(303, "", location="/")
            if MODE == "slow":
                time.sleep(5)
            sleep = re.search(r"SLEEP\((\d+)\)", q.get("pickup", [""])[0])
            if MODE == "vuln" and sleep:
                time.sleep(min(int(sleep.group(1)), 10))
            # With a tariff for the asked number of days (here: 1), the real page fails on a non-numeric pickup.
            if q.get("days") == ["1"] and not q.get("pickup", [""])[0].isdigit():
                return self._send(500, "critical error")
            return self._send(200, "<html><body>price page</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
