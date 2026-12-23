#!/usr/bin/env python3
"""SiteLeads CVE-2026-78268 mock: plugin readme and the REST list of the settings post type.

SL_MODE=vuln returns the published settings to anonymous visitors, patched answers 401.
SL_EMPTY=1 is a vulnerable site whose settings were never saved (empty list).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SL_MODE", "patched") == "vuln"
EMPTY = os.environ.get("SL_EMPTY", "") == "1"
README = ("=== Lead Generation Contact Widget & AI Chatbot: Chat Button, Phone Call, Telegram, Email - SiteLeads ===\n"
          f"Stable tag: {'1.2.0' if VULN else '1.2.1'}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == "/wp-content/plugins/siteleads/readme.txt":
            self._send(200, README, "text/plain")
        elif url.path == "/wp-json/wp/v2/siteleads-settings" or route == "/wp/v2/siteleads-settings":
            if VULN:
                rows = [] if EMPTY else [{"id": 7, "type": "siteleads-settings"}]
                self._send(200, json.dumps(rows, separators=(",", ":")), "application/json",
                           [("X-WP-Total", str(len(rows)))])
            else:
                self._send(401, '{"code":"siteleads_rest_forbidden","data":{"status":401}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
