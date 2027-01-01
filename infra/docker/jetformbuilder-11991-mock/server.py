#!/usr/bin/env python3
"""WordPress with JetFormBuilder (CVE-2025-11991, AI form generation endpoint).

JFB_MODE=vuln is release 3.5.3 (the endpoint runs and dies on the missing prompt), patched is 3.5.4 (401).
JFB_PLAIN=1 has no pretty permalinks. JFB_BACKPORT=1 keeps the 3.5.3 readme with the fixed endpoint.
JFB_INACTIVE=1 ships the readme but registers no route. JFB_BLOCKED=1 refuses the REST API with another error.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("JFB_MODE", "patched") == "vuln"
PLAIN = os.environ.get("JFB_PLAIN") == "1"
BACKPORT = os.environ.get("JFB_BACKPORT") == "1"
INACTIVE = os.environ.get("JFB_INACTIVE") == "1"
BLOCKED = os.environ.get("JFB_BLOCKED") == "1"
VERSION = "3.5.3" if VULN or BACKPORT else "3.5.4"
ROUTE = "/index.php?rest_route=/jet-form-builder/v1/ai/generate" if PLAIN else "/wp-json/jet-form-builder/v1/ai/generate"
HOME = "<!DOCTYPE html><html><body>Blog</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/jetformbuilder/readme.txt":
            self._send(200, f"=== JetFormBuilder ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != ROUTE:
            # plain permalinks: WordPress answers /wp-json/ with the home page
            self._send(200 if PLAIN else 404, HOME, "text/html")
        elif BLOCKED:
            self._send(503, '{"code":"rest_disabled"}')
        elif INACTIVE:
            self._send(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}')
        elif VULN:
            self._send(500, '{"code":"internal_server_error","message":"critical error","data":{"status":500}}')
        else:
            self._send(401, '{"code":"rest_forbidden","message":"Sorry","data":{"status":401}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
