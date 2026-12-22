#!/usr/bin/env python3
"""F5-TTS finetune Gradio mock — CVE-2026-43624.

F5_MODE: vuln (path printed for an absolute project name), patched (event: error), other (another Gradio app).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("F5_MODE", "patched")
TITLE = "Image Upscaler" if MODE == "other" else "F5 TTS Automatic Finetune"
CONFIG = json.dumps({"version": "5.50.0", "api_prefix": "/gradio_api",
                     "components": [{"type": "markdown", "props": {"value": "# " + TITLE}}],
                     "dependencies": [{"api_name": "create_metadata"}]})
PROJECTS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/config":
            return self._send(200, CONFIG)
        prefix = "/gradio_api/call/create_metadata/"
        name = PROJECTS.get(self.path[len(prefix):]) if self.path.startswith(prefix) else None
        if name is None:
            return self._send(404, "{}")
        if MODE != "vuln" and os.path.isabs(name):
            return self._send(200, "event: error\ndata: null\n\n", "text/event-stream")
        path = os.path.join("/app/data", name, "metadata.csv")
        self._send(200, "event: complete\ndata: " + json.dumps(["The file was not found in " + path, ""]) + "\n\n",
                   "text/event-stream")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if self.path != "/gradio_api/call/create_metadata":
            return self._send(404, "{}")
        name = json.loads(self.rfile.read(n))["data"][0]
        event = "%032x" % (len(PROJECTS) + 1)
        PROJECTS[event] = name
        self._send(200, json.dumps({"event_id": event}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
