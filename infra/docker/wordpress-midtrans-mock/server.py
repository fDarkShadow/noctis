#!/usr/bin/env python3
"""Midtrans-WooCommerce notification endpoint mock (CVE-2026-39758).

MIDTRANS_MODE   vuln    2.32.3: the posted JSON is echoed raw
                patched 2.32.4: the echo is HTML-escaped
                echo    a catch-all echo server without the Midtrans endpoint banner
MIDTRANS_PREFIX directory WordPress lives under (default "")
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MIDTRANS_MODE", "patched")
PREFIX = os.environ.get("MIDTRANS_PREFIX", "")
ENDPOINT = PREFIX + "/?wc-api=WC_Gateway_Midtrans"
BANNER = ("This endpoint is for Midtrans notification URL (HTTP POST). This message will be shown if opened "
          "using browser (HTTP GET).")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "echo" and self.path == ENDPOINT:
            self._send(200, BANNER)
        else:
            self._send(200, "<html><body>Shop</body></html>")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE != "echo" and self.path != ENDPOINT:
            self._send(404, "Not found")
            return
        try:
            posted = json.loads(raw)
        except ValueError:
            posted = {}
        dump = "Array\n(\n" + "".join(f"    [{k}] => {v}\n" for k, v in posted.items()) + ")\n"
        if MODE == "patched":
            dump = html.escape(dump)
        self._send(200, "Notification Received: \n" + dump)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
