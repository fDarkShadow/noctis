#!/usr/bin/env python3
"""LLaVA Gradio demo mock for CVE-2024-12070: only GET /config.
LLAVA_MODE: vuln (Gradio 3.35.2, 1.6 page) | patched (Gradio 4.16.0) | old (3.35.2 before the 1.6 models) | other."""
import json
import os
import time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("LLAVA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/config":
            return self._send(404, "Not found")
        links = '<a href="https://llava-vl.github.io">Project Page</a>'
        if MODE != "old":
            links += ' <a href="https://llava-vl.github.io/blog/2024-01-30-llava-1-6/">LLaVA-v1.6</a>'
        conf = {"version": "4.16.0\n" if MODE == "patched" else "3.35.2\n", "mode": "blocks",
                "components": [{"id": 1, "type": "markdown", "props": {"value": "<h1>LLaVA: Large Language and Vision Assistant</h1><p>%s</p>" % links}}],
                "title": "LLaVA"}
        if MODE == "other":
            conf = {"version": "3.35.2\n", "title": "Gradio", "components": []}
        self._send(200, json.dumps(conf), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
