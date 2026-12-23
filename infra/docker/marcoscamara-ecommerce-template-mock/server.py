#!/usr/bin/env python3
"""Ecommerce Template checkout session lookup (CVE-2026-90896). Modes (SHOP_MODE): vuln, patched (401), other (another API)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SHOP_MODE", "patched")
REPLIES = {
    "vuln": (400, '{"statusCode":400,"message":"Invalid CheckoutSession ID","details":{"formErrors":[],"fieldErrors":'
                  '{"session_id":["Invalid input: expected string, received null"]}}}'),
    "patched": (401, '{"statusCode":401,"message":"Unauthorized"}'),
    "other": (400, '{"statusCode":400,"message":"Bad request"}'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        code, body = REPLIES[MODE] if urlsplit(self.path).path == "/api/stripe/checkout_sessions" else (404, "{}")
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
