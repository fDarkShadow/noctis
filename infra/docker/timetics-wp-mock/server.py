#!/usr/bin/env python3
"""Timetics (WordPress plugin) mock for CVE-2025-64268.

TT_MODE  vuln     1.0.44: the staff route answers anonymous visitors
         patched  1.0.45: the route answers 401 rest_forbidden
         blocked  the whole REST API is closed to visitors, readme announces TT_VERSION
         other    no Timetics: every REST route is unknown
         inactive 1.0.44 files left on disk, plugin not active: unknown route, readme served
TT_PREFIX  directory WordPress lives under (default "")
TT_VERSION version in readme.txt (default 1.0.44, patched 1.0.45)
TT_PLAIN   "1": plain permalinks, only ?rest_route= answers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TT_MODE", "patched")
PREFIX = os.environ.get("TT_PREFIX", "")
VERSION = os.environ.get("TT_VERSION", "1.0.45" if MODE == "patched" else "1.0.44")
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
        route = None
        if url.path == PREFIX + "/":
            route = parse_qs(url.query).get("rest_route", [None])[0]
        elif url.path.startswith(PREFIX + "/wp-json/") and not PLAIN:
            route = url.path[len(PREFIX + "/wp-json"):]
        if route is not None:
            if MODE == "blocked":
                return self._send(401, '{"code":"rest_login_required","message":"REST API restricted","data":{"status":401}}')
            if route != "/timetics/v1/staffs" or MODE in ("other", "inactive"):
                return self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')
            if MODE == "vuln":
                return self._send(200, '{"success":1,"data":{"total":2,"items":[{"id":1,"full_name":"admin","first_name":"","last_name":"","user_name":"admin","email":"admin@example.invalid","phone":"","image":"http:\\/\\/localhost\\/a.png","status":1,"service":false,"schedule":[]}]}}')
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        if url.path == PREFIX + "/wp-content/plugins/timetics/readme.txt" and MODE != "other":
            return self._send(200, "===Appointment Booking Calendar - WP Timetics Booking Plugin ===\nContributors: arraytics\nStable tag: %s\n\n== Description ==\n" % VERSION, "text/plain")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
