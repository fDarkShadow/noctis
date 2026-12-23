#!/usr/bin/env python3
"""Apache APISIX mock (CVE-2026-124679, 124680). MOCK_MODE: vuln (3.19.0), patched (3.20.0),
old (3.17.0), hidden (version hidden), other (nginx)."""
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

    def version_string(self):
        return {"vuln": "APISIX/3.19.0", "patched": "APISIX/3.20.0", "old": "APISIX/3.17.0",
                "hidden": "APISIX", "other": "nginx/1.27.0"}[MODE]

    def do_GET(self):
        self._send(404, '{"error_msg":"404 Route Not Found"}\n', "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
