#!/usr/bin/env python3
"""MLflow basic-auth mock (CVE-2026-2652): MLFLOW_MODE vuln (3.9.0) / patched (3.10.0) / noauth / other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MLFLOW_MODE", "patched")
DENIED = ("You are not authenticated. Please see https://www.mlflow.org/docs/latest/auth/index.html"
          "#authenticating-to-mlflow on how to authenticate.")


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

    def do_GET(self):
        path = self.path.split("?")[0]
        jobs = path.startswith("/ajax-api/3.0/jobs/")
        if MODE == "other" or not (jobs or path == "/api/2.0/mlflow/experiments/search"):
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched" or (MODE == "vuln" and not jobs):
            return self._send(401, DENIED, "text/plain")
        if jobs:
            return self._send(404, '{"detail":"Job with ID %s not found"}' % path.rsplit("/", 1)[1])
        self._send(200, '{"experiments":[]}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
