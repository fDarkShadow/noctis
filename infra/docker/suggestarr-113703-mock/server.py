#!/usr/bin/env python3
# Mock for SuggestArr CVE-2026-113703 (local_bypass + X-Forwarded-For).
# SUGGESTARR_MODE: vuln (2.16.1) | patched (3.0.0: decision on the real peer) |
# open (auth disabled: every client is admin) | other (every path returns the same page).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SUGGESTARR_MODE", "patched")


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

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html>welcome 127.0.0.1</html>", "text/html")
            return
        if self.path != "/api/users":
            self._send(200, "<html><title>SuggestArr</title></html>", "text/html")
            return
        claimed = self.headers.get("X-Forwarded-For", "")
        if MODE == "open" or (MODE == "vuln" and claimed == "127.0.0.1"):
            self._json(200, [{"id": 1, "is_active": True, "role": "admin", "username": "admin",
                              "visible_tabs": "requests,jobs,profile"}])
        else:
            self._json(401, {"error": "Authentication required"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
