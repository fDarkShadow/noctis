#!/usr/bin/env python3
"""Nango orchestrator API (CVE-2026-125759). Modes (NANGO_ORCH_MODE): vuln, patched, other (unrelated catch-all)."""
import hashlib
import json
import re
import uuid
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NANGO_ORCH_MODE", "patched")
TASKS = {}
# The only statement the mock "runs" when the NOTIFY payload is concatenated.
INJECTION = re.compile(r"'; SELECT pg_sleep\(0\.5\); UPDATE tasks SET owner_key=md5\('([^':]*)'\) WHERE name='([^':]*)'; --")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self):
        try:
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        if self.path == "/health":
            self._send(200, '{"status":"ok"}')
        else:
            self._send(404, "{}")

    def do_POST(self):
        body = self._json()
        if MODE == "other":
            self._send(200, '{"ok":true}')
        elif self.path == "/v1/immediate":
            missing = [k for k in ("name", "group", "retry", "timeoutSettingsInSecs", "args") if k not in body]
            if missing:
                self._send(400, json.dumps({"error": {"code": "invalid_request", "errors": [
                    {"code": "invalid_type", "path": [k]} for k in missing]}}, separators=(",", ":")))
                return
            task = {"id": str(uuid.uuid4()), "name": body["name"], "groupKey": body["group"]["key"], "ownerKey": None}
            TASKS[task["id"]] = task
            match = INJECTION.search(task["groupKey"])
            if MODE == "vuln" and match and match.group(2) == task["name"]:
                task["ownerKey"] = hashlib.md5(match.group(1).encode()).hexdigest()
            self._send(200, json.dumps({"taskId": task["id"], "retryKey": str(uuid.uuid4())}, separators=(",", ":")))
        elif self.path == "/v1/tasks/search":
            found = [TASKS[i] for i in body.get("ids", []) if i in TASKS]
            self._send(200, json.dumps(found, separators=(",", ":")))
        else:
            self._send(404, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
