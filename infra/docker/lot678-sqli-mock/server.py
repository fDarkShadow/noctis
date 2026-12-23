#!/usr/bin/env python3
"""Time-based SQL injection mock: NetArtMedia scripts and uHotelBooking.

LOT678_APP: netart | mall | uhotel
LOT678_MODE: vuln | patched | slow (every request takes 4 s, injected or not) | sub (vuln, installed under /jobsportal)
"""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT678_APP", "netart")
MODE = os.environ.get("LOT678_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _query(self, value):
        if MODE == "slow" or (MODE in ("vuln", "sub") and "SLEEP(IF(1=1,4,0))" in value):
            time.sleep(4)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if url.path != "/index.php":
            return self._send(404, "Not found")
        if APP == "uhotel":
            self._query(args.get("system_page", [""])[0])
            return self._send(200, '<html><head><meta name="generator" content="uHotelBooking v2.8.9"></head></html>')
        self._send(200, "<html><body>Listing</body></html>")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if APP != "uhotel" and urlsplit(self.path).path == ("/jobsportal" if MODE == "sub" else "") + "/loginaction.php":
            if APP == "netart":
                self._query(parse_qs(data).get("Email", [""])[0])
            return self._send(200, "Wrong email or password")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
