#!/usr/bin/env python3
"""MasterStudy LMS order-items REST route (CVE-2024-1512).

vuln:    the `user` value reaches SQL; a scalar subquery with SLEEP(IF(a*b=c, n, 0)) is delayed when true.
patched: 3.2.6 — the route only accepts POST, a GET answers rest_no_route.
MOCK_VARIANT: slow = every reply of the route is delayed whatever the value; no_table = vulnerable code but the
order-items table is missing (query fails, readme still announces 3.2.5).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("MASTERSTUDY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
README = "/wp-content/plugins/masterstudy-lms-learning-management-system/readme.txt"
SQL = re.compile(r"\(SELECT 1 FROM \(SELECT SLEEP\(IF\((\d+)\*(\d+)=(\d+),(\d+),0\)\)\)z\)")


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
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == README:
            version = "3.2.5" if VULN else "3.2.6"
            return self._send(200, "=== MasterStudy LMS WordPress Plugin ===\nStable tag: %s\n" % version, "text/plain")
        if query.get("rest_route", [""])[0] != "/lms/stm-lms/order/items":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "slow":
            time.sleep(3)
        elif not VULN:
            return self._send(404, '{"code":"rest_no_route","message":"No route was found"}')
        m = SQL.fullmatch(query.get("user", [""])[0])
        if VULN and VARIANT == "" and m and int(m[1]) * int(m[2]) == int(m[3]):
            time.sleep(int(m[4]) * 2)
        self._send(200, '{"items":[],"total":null,"total_price":0}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
