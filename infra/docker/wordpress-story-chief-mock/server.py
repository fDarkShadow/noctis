#!/usr/bin/env python3
"""StoryChief webhook mock (CVE-2025-7441).

STORYCHIEF_MODE=vuln verifies the MAC with whatever key is configured (empty by default), as 1.0.42 does.
STORYCHIEF_MODE=patched refuses every request while no key is configured, as 1.0.43 does.
SC_KEY sets the configured key, SC_VERSION the announced version. Only the "test" event is implemented.
"""
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("STORYCHIEF_MODE", "patched") == "vuln"
KEY = os.environ.get("SC_KEY", "")
VERSION = os.environ.get("SC_VERSION") or ("1.0.42" if VULN else "1.0.44")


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
        if self.path == "/wp-content/plugins/story-chief/readme.txt":
            self._send(200, f"=== StoryChief ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path not in ("/wp-json/storychief/webhook", "/?rest_route=/storychief/webhook"):
            self._send(404, "Not found", "text/plain")
            return
        try:
            payload = json.loads(raw)
            given = payload["meta"].pop("mac")
            # PHP json_encode of the decoded payload: compact, slashes escaped.
            signed = json.dumps(payload, separators=(",", ":")).replace("/", "\\/")
            good = hmac.new(KEY.encode(), signed.encode(), hashlib.sha256).hexdigest()
            ok = (VULN or KEY.strip() != "") and hmac.compare_digest(given, good)
        except (ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            self._send(400, '{"code":"invalid_mac","message":"The Mac is invalid","data":{"status":400}}')
            return
        self._send(200, json.dumps({"meta": {"plugin_version": VERSION, "versioning": [
            {"type": "cms_type", "value": "wordpress"}]}, "mac": "0"}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
