#!/usr/bin/env python3
"""Mock of the LMDeploy API server (CVE-2026-119706, CVE-2025-66455).

LMDEPLOY_MODE: vuln (no API keys), patched (API keys required), other (a different
OpenAI-compatible server that rejects the same request body), fixed (no API keys, 0.16.0 routes)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LMDEPLOY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data):
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        if MODE != "patched":
            return False
        self._send(401, {"message": "Unauthorized.", "type": "authentication_error", "code": 401,
                         "param": None, "object": "error"})
        return True

    def do_GET(self):
        if self._unauthorized():
            return
        if self.path == "/v1/models":
            owner = "vllm" if MODE == "other" else "lmdeploy"
            return self._send(200, {"object": "list", "data": [
                {"id": "Qwen/Qwen2-7B", "object": "model", "owned_by": owner}]})
        if self.path == "/distserve/engine_info" and MODE == "turbomind":
            return self._send(500, {"detail": "Internal Server Error"})
        if self.path == "/distserve/engine_info" and MODE != "fixed":
            return self._send(200, '{"tp_size":1,"dp_size":1,"ep_size":1,"dp_rank":0,"block_size":64}')
        # Routes of releases before 0.16.0 (CVE-2025-66455); LMDEPLOY_MODE=fixed is 0.16.0 or later.
        if self.path == "/distserve/p2p_connect" or (self.path == "/v1/chat/interactive" and MODE != "fixed"):
            return self._send(405, {"detail": "Method Not Allowed"})
        self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self._unauthorized():
            return
        if self.path == "/update_weights":
            return self._send(400, {"message": "serialized_named_tensors: Field required",
                                    "type": "invalid_request_error", "code": 400, "param": None,
                                    "object": "error"})
        self._send(404, {"detail": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
