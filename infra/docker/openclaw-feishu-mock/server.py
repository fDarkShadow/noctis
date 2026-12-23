#!/usr/bin/env python3
"""OpenClaw Feishu webhook mock (CVE-2026-32974), replies copied from real openclaw 2026.3.11 / 2026.3.12.

OPENCLAW_FEISHU_MODE: vuln (no encryptKey), patched (2026.3.12), encrypted (2026.3.11 with encryptKey),
other (a Feishu bot without the OpenClaw request guards).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENCLAW_FEISHU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct=None):
        body = body.encode()
        self.send_response(code)
        if ct:
            self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/feishu/events":
            return self._send(404)
        if MODE != "other" and "application/json" not in self.headers.get("Content-Type", ""):
            return self._send(415, "Unsupported Media Type", "text/plain; charset=utf-8")
        try:
            event = json.loads(raw)["header"]["event_type"]
        except (ValueError, KeyError, TypeError):
            event = "noctis.00000000-0000-0000-0000-000000000000"
        if MODE == "patched":
            return self._send(401, "Invalid signature", "text/plain; charset=utf-8")
        if MODE == "encrypted":
            return self._send(200)
        return self._send(200, json.dumps("no %s event handle" % event))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
