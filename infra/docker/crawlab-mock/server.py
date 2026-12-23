#!/usr/bin/env python3
"""Crawlab GET /system-info. CRAWLAB_MODE: vuln (0.6.3) | patched (0.7.0) | direct (0.6.0, API port) | other"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("CRAWLAB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = "/system-info" if MODE == "direct" else "/api/system-info"
        if self.path != path:
            return self._json(404, {"error": "not found"})
        version = {"vuln": "v0.6.3", "direct": "v0.6.0", "patched": "v0.7.0", "other": "v0.6.3"}[MODE]
        edition = "community" if MODE == "other" else "global.edition.community"
        self._json(200, {"status": "ok", "message": "success", "data": {"edition": edition, "version": version}, "error": ""})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
