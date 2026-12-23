#!/usr/bin/env python3
"""Mock of the Payload import-export plugin's export preview (CVE-2026-105844).

PAYLOAD_MODE: vuln (< 3.88.0), patched (3.88.0: "__proto__" refused), noplugin (no such route),
deny (a server answering 403 with the same error to everything).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PAYLOAD_MODE", "patched")
DENIED = {"errors": [{"message": "You are not allowed to perform this action."}]}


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

    def do_GET(self):
        self._send(404, {"message": "Route not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if MODE == "deny":
            return self._send(403, DENIED)
        if MODE == "noplugin" or self.path != "/api/exports/export-preview":
            return self._send(404, {"message": "Route not found \"%s\"" % self.path})
        data = json.loads(raw or b"{}")
        slug = data.get("collectionSlug")
        if slug not in ("users", "pages"):
            return self._send(400, {"error": "Collection with slug %s not found" % slug})
        if MODE == "patched" and any("__proto__" in f.split(".") for f in data.get("fields", [])):
            return self._send(400, {"errors": [{"message": "Invalid field path."}]})
        if slug == "users":
            return self._send(403, DENIED)
        self._send(200, {"docs": [], "exportTotalDocs": 0, "limit": 10, "page": 1, "totalDocs": 0, "totalPages": 0})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
