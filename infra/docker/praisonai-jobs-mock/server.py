#!/usr/bin/env python3
"""PraisonAI async jobs API mock (CVE-2026-57131).

PRAISONAI_JOBS_MODE: vuln (no authentication), patched (API key required),
other (another service whose /health answers but that is not the jobs API).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PRAISONAI_JOBS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            body = '{"status":"healthy"}' if path == "/health" else '{"jobs":[],"total":0,"page":1,"page_size":1}'
            self._send(200, body)
        elif path == "/health":
            self._send(200, '{"status":"healthy","store":"InMemoryJobStore","executor_stats":{"running_jobs":0}}')
        elif path == "/api/v1/runs":
            if MODE == "vuln":
                self._send(200, '{"jobs":[],"total":0,"page":1,"page_size":1}')
            else:
                self._send(401, '{"error":"Unauthorized"}')
        else:
            self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
