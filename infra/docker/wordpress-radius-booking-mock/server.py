#!/usr/bin/env python3
"""Radius Booking payments REST route (CVE-2026-39764).

RADIUS_MODE  vuln: anonymous listing, the SLEEP injected through order_by delays the reply
             patched: 401 for anonymous clients
             catchall: listing-shaped reply, never delayed
             slow: listing-shaped reply, every answer delayed
RADIUS_PREFIX  directory WordPress lives under
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RADIUS_MODE", "patched")
PREFIX = os.environ.get("RADIUS_PREFIX", "")
LISTING = ('{"success":true,"status_code":200,"meta":{"pagination":{"current_page":1,"last_page":0,'
           '"per_page":1,"total":0,"has_more_pages":false}}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != PREFIX + "/" or query.get("rest_route") != ["/radius-booking/v1/payments"]:
            self._send(404, '{"code":"rest_no_route"}')
        elif MODE == "patched":
            self._send(401, '{"success":false,"status_code":401,"message":"Unauthorized"}')
        else:
            if MODE == "vuln":
                sleep = re.search(r"SLEEP\((\d+)\)", query.get("order_by", [""])[0])
                if sleep:
                    time.sleep(min(int(sleep.group(1)), 10))
            elif MODE == "slow":
                time.sleep(4)
            self._send(200, LISTING)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
