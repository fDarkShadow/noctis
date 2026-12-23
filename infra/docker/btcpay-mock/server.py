#!/usr/bin/env python3
"""BTCPay Server (CVE-2026-119757): vuln (helper routable, 500), patched (404), errorsite (500 everywhere), other product."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("BTCPAY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/login":
            name = "Some App" if MODE == "other" else "btcpayserver"
            self._send(200, "<html><head><title>Sign in</title></head><body data-app=\"%s\">Sign in</body></html>" % name)
        elif path == "/BTC/lnurl" and MODE in ("vuln", "other", "errorsite"):
            self._send(500, "")
        elif MODE == "errorsite":
            self._send(500, "")
        else:
            self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
