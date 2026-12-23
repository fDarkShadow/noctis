#!/usr/bin/env python3
"""SimpleChat mock for CVE-2026-57206.
Modes (SIMPLECHAT_MODE): vuln (< 0.241.206), patched (login required), other (catch-all site that
repeats the requested path in its 404)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SIMPLECHAT_MODE", "patched")
PREFIX = "/api/admin/plugins/health-check/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = (json.dumps(obj) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, {"error": "%s not found" % path})
        elif path.startswith(PREFIX):
            if MODE == "vuln":
                self._send(404, {"error": "Plugin %s not found" % path[len(PREFIX):]})
            else:
                self._send(401, {"error": "Unauthorized", "message": "Authentication required"})
        else:
            self._send(404, {"error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
