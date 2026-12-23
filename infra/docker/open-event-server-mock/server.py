#!/usr/bin/env python3
"""Open Event Server mock (CVE-2026-63101). MOCK_MODE: vuln (1.19.1, export open),
patched (1.20.0, export needs a token), other (an application with a richer /info), catchall (same page everywhere)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"task_url":"ok"}')
        if self.path == "/info":
            if MODE == "other":
                return self._json(200, {"build": {"version": "1.19.1", "artifact": "billing"}})
            return self._json(200, {"build": {"version": "1.20.0" if MODE == "patched" else "1.19.1"}})
        if self.path.startswith("/v1/tasks/") and MODE != "other":
            return self._json(200, {"state": "PENDING"})
        self._json(404, {"error": "Not Found"})

    def do_POST(self):
        self._body()
        if MODE == "catchall":
            return self.do_GET()
        if re.match(r"^/v1/group/\d+/export/followers/csv$", self.path):
            if MODE == "patched":
                return self._json(401, {"error": "Missing JWT in cookies or headers"})
            return self._json(200, {"task_url": "/v1/tasks/0f8fad5b-d9cb-469f-a165-70867728950e"})
        self._json(404, {"error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
