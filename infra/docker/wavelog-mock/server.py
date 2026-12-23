#!/usr/bin/env python3
"""Wavelog public QSL request search (POST /index.php/oqrs/search_log).

WL_MODE   vuln (2.4: callsign concatenated, SLEEP() runs) | patched (2.5: login required, 303)
WL_STATE  "" | "slow" (every answer takes 5 s, a slow patched site that ignores the input)
          | "cloudlog" (another product with the same route: its session cookie is ci_cloudlog)
WL_PREFIX directory Wavelog lives under (default "")
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WL_MODE", "patched") == "vuln"
SLOW = os.environ.get("WL_STATE", "") == "slow"
PREFIX = os.environ.get("WL_PREFIX", "")
EMPTY = '<div class="alert alert-danger">No QSOs were found. It seems you were not active at this time.</div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        cookie = "ci_cloudlog" if os.environ.get("WL_STATE") == "cloudlog" else "ci_wavelog"
        self.send_header("Set-Cookie", cookie + "=0123456789abcdef; path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != PREFIX + "/index.php/oqrs/search_log":
            self._send(404, "Not found")
            return
        if SLOW:
            time.sleep(5)
        elif not VULN:
            self._send(303, headers=[("Location", PREFIX + "/index.php/dashboard")])
            return
        callsign = parse_qs(raw).get("callsign", [""])[0]
        match = re.search(r'" OR \(SELECT 0 FROM \(SELECT SLEEP\((\d)\)\)n\) -- ', callsign)
        if match and VULN:
            time.sleep(int(match.group(1)))
        self._send(200, EMPTY)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
