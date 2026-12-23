#!/usr/bin/env python3
"""Event Tickets mock (CVE-2026-3174).

ET_MODE: vuln (5.27.4) or patched (5.27.5).
ET_VARIANT: no_commerce (REST route not registered), subdir (/blog), other (no plugin),
catchall (every path answers 200 with an empty body, after the readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("ET_MODE", "patched") == "vuln"
VARIANT = os.environ.get("ET_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/blog" if VARIANT == "subdir" else ""
        version = "5.27.4" if VULN else "5.27.5"
        route = parse_qs(url.query).get("rest_route", [""])[0]
        no_route = '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}'
        if VARIANT == "other":
            self._send(404, "Not found")
        elif url.path == base + "/wp-content/plugins/event-tickets/readme.txt":
            self._send(200, f"=== Event Tickets and Registration ===\nStable tag: {version}\n", "text/plain")
        elif VARIANT == "catchall":
            self._send(200, "", "application/json")
        elif url.path == base + "/" and route == "/tribe/tickets/v1/commerce/stripe/return" and VARIANT != "no_commerce":
            if VULN:
                self._send(200, "", "application/json")
            else:
                self._send(401, '{"code":"rest_forbidden","message":"Sorry","data":{"status":401}}', "application/json")
        elif url.path == base + "/" and route:
            self._send(404, no_route, "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
