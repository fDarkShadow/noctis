#!/usr/bin/env python3
# CVE-2026-76243, shapes captured from stigmem-node 0.9.0a1 / 0.9.0a2.
# STIGMEM_VARIANT=declared-only: declares auth "none" but the facts API answers 401.
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("STIGMEM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("STIGMEM_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/.well-known/stigmem":
            auth = "none" if VULN else "required"
            self._send(200, json.dumps({"version": "1.0", "node_id": "stigmem:node:mock", "auth": auth,
                                        "spec": "https://github.com/eidetic-labs/stigmem/blob/main/spec/stigmem-spec-v1.0.md"}),
                       "application/json")
        elif path == "/v1/facts" and VULN and VARIANT != "declared-only":
            self._send(200, json.dumps({"facts": [], "total": 0, "cursor": None}), "application/json")
        elif path == "/v1/facts":
            self._send(401, json.dumps({"detail": "Authorization header required"}), "application/json")
        else:
            self._send(404, json.dumps({"detail": "Not Found"}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
