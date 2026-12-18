#!/usr/bin/env python3
"""Elasticsearch HTTP detection mock (no CVE). GET / only.

ES_DETECT_MODE
  vuln     200 JSON banner (build_hash, lucene_version, tagline)
  secured  401 security_exception JSON with X-elastic-product: Elasticsearch
  cloud    404 {"ok":false,"message":"Unknown resource."} with X-Cloud-Request-Id
  patched  not Elasticsearch: plain 404
  partial  200 JSON without any Elasticsearch marker (FP guard)
  lookalike 200 JSON with build_hash and lucene_version but no elasticsearch name/tagline
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ES_DETECT_MODE", "patched")
BANNER = {"name": "node-1", "cluster_name": "docker-cluster", "version": {"number": "7.17.9", "build_hash": "ef48222", "build_date": "2023-01-31", "lucene_version": "8.11.1"}, "tagline": "You Know, for Search"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            if MODE == "vuln":
                return self._send(200, json.dumps(BANNER))
            if MODE == "secured":
                return self._send(401, '{"error":{"type":"security_exception"},"status":401}', extra=[("X-elastic-product", "Elasticsearch")])
            if MODE == "cloud":
                return self._send(404, '{"ok":false,"message":"Unknown resource."}', extra=[("X-Cloud-Request-Id", "abc123")])
            if MODE == "partial":
                return self._send(200, '{"status":"ok"}')
            if MODE == "lookalike":
                return self._send(200, '{"build_hash":"x","lucene_version":"1"}')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
