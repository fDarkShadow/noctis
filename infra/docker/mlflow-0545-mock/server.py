#!/usr/bin/env python3
# Mock for MLflow CVE-2026-0545: job endpoints outside basic-auth.
# MLFLOW_MODE: vuln (3.9.0 + basic-auth) | patched (3.10.0: 401) | noauth (no
# basic-auth app, everything open: not this CVE) | other (auth on, the job path is an
# unknown route answering a plain 404).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MLFLOW_MODE", "patched")
DENIED = ("You are not authenticated. Please see https://www.mlflow.org/docs/latest/auth/"
          "index.html#authenticating-to-mlflow on how to authenticate.")


class Handler(BaseHTTPRequestHandler):
    server_version = "uvicorn"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _deny(self):
        self._send(401, DENIED, "text/html; charset=utf-8", [("WWW-Authenticate", 'Basic realm="mlflow"')])

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/ajax-api/3.0/jobs/"):
            if MODE == "patched":
                self._deny()
            elif MODE == "other":
                self._send(404, json.dumps({"detail": "Not Found"}, separators=(",", ":")))
            else:
                job = path.rsplit("/", 1)[-1]
                self._send(404, json.dumps({"detail": "Job with ID %s not found" % job}, separators=(",", ":")))
        elif path.startswith("/api/2.0/mlflow/experiments/search"):
            if MODE == "noauth":
                self._send(200, '{"experiments": []}')
            else:
                self._deny()
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
