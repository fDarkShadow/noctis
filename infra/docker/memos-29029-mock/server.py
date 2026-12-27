#!/usr/bin/env python3
"""Memos mock (CVE-2024-29029): public status and the /o/get/image fetcher.

MEMOS_MODE  vuln (0.21.0, /api/v1/status), old (0.13.2, /api/status), blind (0.21.0, the image route is gone),
            ancient (0.8.0, no customizedProfile), patched (0.22.0), other (another application with a status resource).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEMOS_MODE", "patched")
VERSION = {"ancient": "0.8.0", "old": "0.13.2", "patched": "0.22.0"}.get(MODE, "0.21.0")
STATUS = "/api/status" if MODE in ("old", "ancient") else "/api/v1/status"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, {"profile": {"version": "0.21.0"}})
        if MODE == "patched" and url.path == "/api/v1/workspace/profile":
            return self._send(200, {"version": VERSION, "mode": "prod"})
        if MODE != "patched" and url.path == STATUS:
            profile = {"mode": "prod", "version": VERSION}
            status = {"host": None, "profile": profile, "customizedProfile": {"name": "memos"}}
            if MODE == "ancient":
                status = {"host": None, "profile": profile, "allowSignUp": False, "additionalStyle": ""}
            return self._send(200, {"data": status} if MODE in ("old", "ancient") else status)
        if MODE in ("vuln", "old", "ancient") and url.path == "/o/get/image":
            target = parse_qs(url.query).get("url", [""])[0]
            try:
                urllib.request.urlopen(target, timeout=5).read()
            except OSError:
                pass
            return self._send(400, {"message": "Failed to get image url: " + target})
        self._send(404, {"message": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
