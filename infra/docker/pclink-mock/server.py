#!/usr/bin/env python3
"""PCLink mock (CVE-2026-160873). PCLINK_MODE: vuln (5.2.0), patched (5.2.1), proxied (5.2.0 behind a proxy
that answers 502 on the approval route: only the version is left), other (another product)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PCLINK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code, name, message):
        self._send(code, {"code": name, "message": message, "retryable": False, "details": None, "detail": message})

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == "/status":
            self._send(200, {"status": "running", "server_running": True, "web_ui_running": True,
                             "mobile_api_enabled": True, "version": "5.2.1" if MODE == "patched" else "5.2.0"})
        else:
            self._error(404, "NOT_FOUND", "Not Found")

    def do_POST(self):
        if urlsplit(self.path).path != "/ui/pairing/approve" or MODE == "other":
            self._error(404, "NOT_FOUND", "Not Found")
        elif MODE == "vuln":
            self._error(404, "NOT_FOUND", "Request not found or ID missing")
        elif MODE == "proxied":
            self._error(502, "UPSTREAM_UNAVAILABLE", "Bad gateway")
        else:
            self._error(401, "UNAUTHORIZED", "No session token")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
