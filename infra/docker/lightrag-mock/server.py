#!/usr/bin/env python3
"""LightRAG mock for CVE-2026-61740.
Modes (LIGHTRAG_MODE): vuln (1.5.3, API key only), patched (1.5.4, API key only), open (no API key,
no accounts: nothing to bypass), other (another application)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIGHTRAG_MODE", "patched")
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJndWVzdCIsInJvbGUiOiJndWVzdCJ9.bm9jdGlzLW1vY2stc2lnbmF0dXJl"
STATUS = {"autoscanned": False, "busy": False, "job_name": "-", "docs": 0, "latest_message": "",
          "history_messages": []}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, {"detail": "Not Found"})
        elif path == "/auth-status":
            self._send(200, {"auth_configured": False, "access_token": TOKEN, "token_type": "bearer",
                             "auth_mode": "disabled", "core_version": "1.5.3" if MODE == "vuln" else "1.5.4",
                             "api_version": "0311"})
        elif path == "/documents/pipeline_status":
            bearer = self.headers.get("Authorization") == "Bearer " + TOKEN
            if MODE == "open" or (MODE == "vuln" and bearer):
                self._send(200, STATUS)
            else:
                self._send(403, {"detail": "API Key required"})
        else:
            self._send(404, {"detail": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
