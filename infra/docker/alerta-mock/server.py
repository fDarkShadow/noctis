#!/usr/bin/env python3
"""Alerta API mock (CVE-2026-156577).

ALERTA_VERSION  version announced by /management/status (default 9.1.0)
ALERTA_MODE     vuln    AUTH_REQUIRED + ALLOW_READONLY on a build whose permission decorator skips the scope check:
                        an unauthenticated client reaches the admin-only user listing
                patched the scope check is enforced: /users answers 401 (status still readable by the read-only scope)
                locked  AUTH_REQUIRED without ALLOW_READONLY: every route answers 401
                other   a different product (404 everywhere)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("ALERTA_VERSION", "9.1.0")
MODE = os.environ.get("ALERTA_MODE", "patched")
UNAUTH = {"code": 401, "errors": None, "message": "Missing authorization API Key or Bearer Token",
          "requestId": "00000000-0000-0000-0000-000000000000", "status": "error"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other":
            return self._json(404, {"error": "not found"})
        if MODE == "locked":
            return self._json(401, UNAUTH)
        if path == "/management/status":
            return self._json(200, {"application": "alerta", "metrics": [], "time": 1766376419000,
                                    "uptime": 1000, "version": VERSION})
        if path == "/users":
            if MODE == "vuln":
                return self._json(200, {"domains": ["*"], "message": "not found", "more": False, "page": 1,
                                        "pageSize": 50, "pages": 0, "status": "ok", "total": 0, "users": []})
            return self._json(401, UNAUTH)
        self._json(404, {"code": 404, "message": "not found", "status": "error"})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
