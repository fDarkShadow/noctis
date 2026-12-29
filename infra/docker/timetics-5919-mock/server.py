#!/usr/bin/env python3
"""Timetics (WordPress plugin) mock for CVE-2025-5919.

TT_MODE  vuln     1.0.36: the booking route runs for anonymous visitors
         patched  1.0.37: the route answers 401 rest_forbidden
         blocked  the whole REST API is closed to visitors, readme announces TT_VERSION
         other    no Timetics: every REST route is unknown
         inactive 1.0.36 files left on disk, plugin not active: unknown route, readme served
         catchall not WordPress: every path answers 200 with an unrelated JSON error
TT_PREFIX  directory WordPress lives under (default "")
TT_VERSION version in readme.txt (default 1.0.36, patched 1.0.37)
TT_PLAIN   "1": plain permalinks, only ?rest_route= answers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TT_MODE", "patched")
PREFIX = os.environ.get("TT_PREFIX", "")
VERSION = os.environ.get("TT_VERSION", "1.0.37" if MODE == "patched" else "1.0.36")
PLAIN = os.environ.get("TT_PLAIN", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, '{"success":0,"error":"not found"}')
        route = None
        if url.path == PREFIX + "/":
            route = parse_qs(url.query).get("rest_route", [None])[0]
        elif url.path.startswith(PREFIX + "/wp-json/") and not PLAIN:
            route = url.path[len(PREFIX + "/wp-json"):]
        if route is not None:
            if MODE == "blocked":
                return self._send(401, '{"code":"rest_login_required","message":"REST API restricted","data":{"status":401}}')
            if not route.startswith("/timetics/v1/bookings/") or MODE in ("other", "inactive"):
                return self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')
            if MODE == "vuln":
                return self._send(200, '{"success":0,"status_code":404,"message":"Invalid booking id.","data":[]}')
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        if url.path == PREFIX + "/wp-content/plugins/timetics/readme.txt" and MODE != "other":
            return self._send(200, "===Appointment Booking and Scheduling Calendar Plugin - WP Timetics ===\nContributors: arraytics\nStable tag: %s\n\n== Description ==\n" % VERSION, "text/plain")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
