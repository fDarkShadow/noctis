#!/usr/bin/env python3
"""Flowise login check (CVE-2024-8181).

FLOWISE_MODE  vuln     a public route named anywhere in the URL skips the login
              old      same flaw, on a release whose public list has no /api/v1/ping
              patched  only the path is compared
              open     no username set: the API answers anyone
              other    another application with the same routes
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FLOWISE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            title = "Other app" if MODE == "other" else "Flowise - Low-code LLM apps builder"
            return self._send(200, "<html><head><title>%s</title></head></html>" % title, "text/html")
        if path != "/api/v1/chatflows":
            return self._send(404, "{}")
        public = ["/api/v1/prediction/"] + ([] if MODE == "old" else ["/api/v1/ping"])
        skips = MODE in ("vuln", "old", "other") and any(route in self.path for route in public)
        if MODE == "open" or skips:
            return self._send(200, "[]")
        self._send(401, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
