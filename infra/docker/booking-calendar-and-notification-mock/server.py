#!/usr/bin/env python3
"""Booking Calendar and Notification delete_posts route mock. No fixed release exists: patched is a hypothetical 4.0.4 that requires a login.

BCN_MODE: vuln, patched (version 4.0.4, the injection is refused), blocked (vulnerable version, the
injectable route answers 403: version branch only), absent (plugin not installed).
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BCN_MODE", "patched")
VERSION = "4.0.4" if MODE in ("patched", "slow") else "4.0.3"


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, post):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "absent":
            return self._send(404, "Not found", "text/plain")
        if url.path in ["/wp-content/plugins/booking-calendar-and-notification/" + f for f in ('readme.txt',)]:
            return self._send(200, "=== Booking Calendar and Notification ===\nStable tag: %s\n" % VERSION, "text/plain")
        route = query.get("rest_route", [""])[0]
        if route == "/wpcb/delete_posts" and self.command == "POST":
            if MODE != "vuln":
                return self._send(403 if MODE == "blocked" else 401, '{"code":"rest_forbidden"}')
            value = json.loads(post or b"{}").get("ids", [""])[0]
            m = re.match(r"SELECT CASE WHEN (\d+)\*(\d+)=(\d+) THEN -1 ELSE \(SELECT -1 UNION SELECT -2\) END$", value)
            if not m:
                return self._send(200, "false")
            return self._send(200, "0" if int(m.group(1)) * int(m.group(2)) == int(m.group(3)) else "false")
        return self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        self._handle(self.rfile.read(int(self.headers.get("Content-Length") or 0)))


if __name__ == "__main__":
    serve(Handler, Server)
