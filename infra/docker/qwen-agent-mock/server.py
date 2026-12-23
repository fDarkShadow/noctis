#!/usr/bin/env python3
"""Qwen-Agent BrowserQwen mock (CVE-2026-82275): Gradio /config of 0.0.34.

QWEN_MODE: vuln, patched (login required: 401), other (another Gradio app).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("QWEN_MODE", "patched")


def config(title, label):
    return json.dumps({"version": "5.23.1", "api_prefix": "/gradio_api", "mode": "blocks", "components": [
        {"id": 1, "type": "markdown", "props": {"value": title, "elem_classes": ["title"]}},
        {"id": 2, "type": "textbox", "props": {"label": label, "elem_id": "cmd"}}]})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/config":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "patched":
            return self._send(401, '{"detail":{"error":"Not authenticated"}}')
        if MODE == "other":
            return self._send(200, config("Qwen chat demo", "Message"))
        self._send(200, config("Qwen Agent: BrowserQwen", "Qwen's Inner Thought"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
