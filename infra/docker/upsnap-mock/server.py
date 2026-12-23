#!/usr/bin/env python3
"""Mock of UpSnap superuser registration (CVE-2026-49819).

UPSNAP_MODE: vuln (no superuser yet), configured (vulnerable release with a superuser),
patched (5.4.0, route removed), other (another PocketBase application)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UPSNAP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        if urlsplit(self.path).path == "/api/collections/settings_public/records" and MODE != "other":
            return self._json(200, {"items": [{"collectionName": "settings_public",
                                               "setup_completed": MODE == "configured"}], "totalItems": 1})
        return self._json(404, {"data": {}, "message": "The requested resource wasn't found.", "status": 404})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if urlsplit(self.path).path == "/api/upsnap/init-superuser" and MODE in ("vuln", "configured"):
            if MODE == "configured":
                return self._json(400, {"data": {}, "message": "An initial superuser already exists.", "status": 400})
            data = json.loads(raw or b"{}")
            if data.get("password") != data.get("password_confirm"):
                return self._json(400, {"data": {}, "message": "Password don't match.", "status": 400})
            return self._json(400, {"data": {}, "message": "Failed to create initial superuser.", "status": 400})
        return self._json(404, {"data": {}, "message": "The requested resource wasn't found.", "status": 404})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
