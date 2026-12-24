#!/usr/bin/env python3
"""Rasa HTTP API mock: replies copied from a real rasa/rasa:3.6.20 started with --enable-api.

RASA_MODE    vuln (3.6.20) or patched (3.6.21)
RASA_VERSION overrides the announced version (Rasa Pro numbering)
RASA_STATUS  open (no model loaded, 409), loaded (200), auth (401)
RASA_OTHER   "1": another product with a /version route and no Rasa field
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("RASA_VERSION") or ("3.6.20" if os.environ.get("RASA_MODE", "patched") == "vuln" else "3.6.21")
STATUS = os.environ.get("RASA_STATUS", "open")
OTHER = os.environ.get("RASA_OTHER", "") == "1"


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
        path = self.path.split("?", 1)[0]
        if path == "/version":
            info = {"version": VERSION}
            if not OTHER:
                info["minimum_compatible_version"] = "3.5.0"
            self._send(200, json.dumps(info, separators=(",", ":")))
        elif path == "/status" and not OTHER:
            if STATUS == "auth":
                self._send(401, json.dumps({"version": VERSION, "status": "failure",
                                            "message": "User is not authenticated.",
                                            "reason": "NotAuthenticated", "code": 401}))
            elif STATUS == "loaded":
                self._send(200, json.dumps({"model_file": "model.tar.gz", "model_id": "noctis",
                                            "num_active_training_jobs": 0}))
            else:
                self._send(409, json.dumps({"version": VERSION, "status": "failure",
                                            "message": "No agent loaded.",
                                            "reason": "Conflict", "code": 409}))
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
