#!/usr/bin/env python3
"""Simply Schedule Appointments mock (CVE-2025-13754). MOCK_VARIANT: blocked (REST disabled), catch_all, other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSION = "1.6.9.15" if VULN else "1.6.9.17"
README = ("=== Appointment Booking Calendar \u2014 Simply Schedule Appointments Booking Plugin ===\n"
          "Stable tag:        %s\n\n== Changelog ==\n\n= %s =\n* Update\n" % (VERSION, VERSION))
ADMIN = ("<!DOCTYPE html><html><head><link rel='stylesheet' href='/wp-content/plugins/simply-schedule-appointments/"
         "assets/css/unsupported.css'></head><body><div id=\"ssa-admin-app\"></div><script>\n"
         "    var ssa_settings = {\"global\":{}};\n    var ssa_appointment_types = [];\n    var ssa_is_embed = true;\n"
         "</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not Found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if VARIANT == "catch_all":
            return self._send(200, "<html><body><div id=\"ssa-admin-app\"></div>" + self.path + "</body></html>")
        if VARIANT == "other":
            return self._send(404, "Not Found")
        if route == "/ssa/v1/embed-inner-admin" and VARIANT != "blocked":
            if VULN:
                return self._send(200, ADMIN)
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                                   '"data":{"status":401}}', "application/json")
        if path == "/wp-content/plugins/simply-schedule-appointments/readme.txt":
            return self._send(200, README, "text/plain")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
