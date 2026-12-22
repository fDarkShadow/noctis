#!/usr/bin/env python3
"""FireFighter mock — CVE-2026-42864. FIREFIGHTER_MODE: vuln (AllowAny) |
patched (401 without a Bearer token) | other (a different DRF API)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FIREFIGHTER_MODE", "patched")
FIELDS = ["seller_contract_id", "zoho", "platform", "reporter_email",
          "incident_category", "suggested_team_routing"]


def errors(attrs):
    return {"type": "validation_error", "errors": [
        {"code": "required", "detail": "This field is required.", "attr": a} for a in attrs]}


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

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/v2/firefighter/raid/jira_bot":
            return self._send(404, {"detail": "Not found."})
        if MODE == "vuln":
            return self._send(400, errors(FIELDS))
        if MODE == "other":
            return self._send(400, errors(["title"]))
        self._send(401, {"type": "client_error", "errors": [{
            "code": "not_authenticated",
            "detail": "Authentication credentials were not provided.", "attr": None}]})

    def do_GET(self):
        self._send(404, {"detail": "Not found."})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
