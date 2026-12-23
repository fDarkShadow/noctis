#!/usr/bin/env python3
"""SGLang /server_info (CVE-2026-15969). Modes: vuln (0.5.15, LoRA on), patched (0.5.21), nolora."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SGLANG_MODE", "patched")
INFO = {"model_path": "/models/noctis", "port": 30000, "enable_lora": MODE != "nolora",
        "internal_states": [], "version": "0.5.21" if MODE == "patched" else "0.5.15.post1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == "/server_info"
        body = json.dumps(INFO, separators=(",", ":")).encode() if ok else b'{"detail":"Not Found"}'
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
