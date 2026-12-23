#!/usr/bin/env python3
"""Kubeflow Pipelines frontend mock for CVE-2026-54745.
KFP_MODE: vuln (2.16.0, proxy forwards), patched (2.17.0, 410), noloop (2.16.0, proxy reaches only the callback),
blocked (2.16.0 announced, proxy answers 410), catchall (2.17.0, any path returns the health document)."""
import json
import urllib.request
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("KFP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "2.17.0" if MODE in ("patched", "catchall") else "2.16.0"
        health = json.dumps({"buildDate": "", "frontendCommitHash": "85a38e07", "frontendTagName": version,
                             "apiServerReady": True})
        if self.path == "/apis/v1beta1/healthz" or MODE == "catchall":
            return self._send(200, health, "application/json")
        prefix = "/apis/v1beta1/_proxy/"
        if not self.path.startswith(prefix):
            return self._send(404, "Not found")
        if MODE in ("patched", "blocked"):
            return self._send(410, "The generic /_proxy/ endpoint is deprecated and no longer supported.")
        target = self.path[len(prefix):]
        if target == "http://127.0.0.1:3000/apis/v1beta1/healthz" and MODE == "vuln":
            return self._send(200, health, "application/json")
        if not target.startswith(("http://127.0.0.1:3000/", "http://127.0.0.1:1/")):
            try:
                with urllib.request.urlopen(target, timeout=5) as reply:
                    return self._send(reply.status, reply.read().decode("utf-8", "replace"))
            except Exception:
                pass
        self._send(504, "Error occurred while trying to proxy")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
