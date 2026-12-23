#!/usr/bin/env python3
"""Vikunja mock (CVE-2026-91973). VIKUNJA_MODE: vuln (2.5.0, no limit), patched (2.6.0, 429 from the 11th failed
login), limited (2.5.0 behind a proxy that limits), drop (2.5.0 behind a filter that cuts connections), blocked (2.5.0, feeds refused with 403), other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIKUNJA_MODE", "patched")
FAILED = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/v1/info" and MODE != "other":
            version = "v2.6.0" if MODE == "patched" else "v2.5.0"
            return self._send(200, json.dumps({"version": version, "link_sharing_enabled": True,
                                               "available_migrators": ["ticktick"], "caldav_enabled": True}))
        if self.path == "/feeds/notifications.atom":
            if MODE == "blocked":
                return self._send(403, '{"message":"Forbidden"}')
            FAILED.append(1)
            if MODE == "drop" and len(FAILED) > 10:
                self.close_connection = True
                return None
            if MODE in ("patched", "limited") and len(FAILED) > 10:
                return self._send(429, '{"message":"Too Many Requests"}')
            return self._send(401, '{"message":"Unauthorized"}', extra={"WWW-Authenticate": "basic realm=Restricted"})
        self._send(404, '{"message":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
