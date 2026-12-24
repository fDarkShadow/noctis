#!/usr/bin/env python3
"""Booking Calendar Contact Form calendar action (CVE-2016-20068). Modes: vuln (1.0.23, the sleep is obeyed),
noreadme (injectable, readme blocked),
patched (1.0.24), current (1.2.74), blocked (1.0.23 announced, not injectable), other (another plugin)."""
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("BCCF20068_MODE", "patched")
SLEEP = re.compile(r"^1 AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\d+\)$")


def readme():
    if MODE == "current":
        return "=== Booking Calendar Contact Form ===\nStable tag: 1.2.74\n\n== Changelog ==\n\n= 1.0.1 =\n"
    last = "1.1.24" if MODE == "patched" else "1.1.23"
    return "=== Booking Calendar Contact Form ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.0 =\n\n= %s =\n" % last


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
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/booking-calendar-contact-form/README.txt":
            if MODE == "noreadme":
                return self._send(403, "Forbidden")
            return self._send(200, readme())
        query = parse_qs(url.query)
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["dex_bccf_calendar_ajaxevent"]:
            return self._send(400, "0")
        match = SLEEP.search(query.get("id", [""])[0])
        if MODE in ("vuln", "noreadme") and match:
            time.sleep(int(match.group(1)))
        self._send(200, '{"events":[],"isSuccess":true,"msg":""}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
