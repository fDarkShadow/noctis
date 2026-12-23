#!/usr/bin/env python3
"""EPROLO Dropshipping ship-order REST route: token check of release 2.4.2 (vuln) or a strict one (patched).

EPROLO_VARIANT: "plain" serves only ?rest_route= URLs, "unconnected" has no stored token,
"catchall" answers every POST with the "order does not exist" reply.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("EPROLO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("EPROLO_VARIANT", "")
TOKEN = "" if VARIANT == "unconnected" else "5f2b9c0d7a1e4c88b3d6"
ROUTE = "/eprolo/v1/ship-order/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, code, message):
        self._send(200, {"code": code, "message": message, "data": {"status": 200}})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._error("invalid_order", "order does not exist")
        if VARIANT == "plain":
            route = parse_qs(url.query).get("rest_route", [""])[0] if url.path == "/" else ""
        else:
            route = url.path[len("/wp-json"):] if url.path.startswith("/wp-json/") else ""
        if not route.startswith(ROUTE):
            return self._send(404, {"code": "rest_no_route"})
        try:
            body = json.loads(raw)
        except ValueError:
            body = {}
        if not body.get("tracking_number"):
            return self._error("invalid_params", "Tracking number cannot be empty")
        sent = body.get("eprolo_store_token", "")
        # PHP `!=` between a non-empty string and boolean true is false.
        same = sent == TOKEN or (VULN and sent is True)
        if not TOKEN or not sent or not same:
            return self._error("invalid_token", "Token is not configured")
        self._error("invalid_order", "order does not exist")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
