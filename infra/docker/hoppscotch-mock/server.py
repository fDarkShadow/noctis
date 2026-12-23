#!/usr/bin/env python3
"""Hoppscotch backend mock (onboarding routes). HOPPSCOTCH_MODE: vuln | patched.
HOPPSCOTCH_PREFIX serves the routes under /backend (all-in-one subpath access);
HOPPSCOTCH_FRESH=1 is an instance not set up yet, where any configuration post is recorded
as accepted, so the feed must not send one."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HOPPSCOTCH_MODE", "patched")
PREFIX = os.environ.get("HOPPSCOTCH_PREFIX", "")
FRESH = os.environ.get("HOPPSCOTCH_FRESH") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _not_found(self):
        self._send(404, {"message": "Cannot " + self.command + " " + self.path,
                         "error": "Not Found", "statusCode": 404})

    def do_GET(self):
        if self.path == PREFIX + "/v1/onboarding/status":
            self._send(200, {"onboardingCompleted": not FRESH, "canReRunOnboarding": FRESH})
        else:
            self._not_found()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != PREFIX + "/v1/onboarding/config":
            self._not_found()
        elif FRESH:
            self._send(400, {"statusCode": 400, "message": "infra_config/invalid_input"})
        elif MODE == "vuln":
            self._send(400, {"statusCode": 400, "message": "infra_config/invalid_input"})
        else:
            self._send(400, {"statusCode": 400, "message": "onboarding/cannot_be_rerun"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
