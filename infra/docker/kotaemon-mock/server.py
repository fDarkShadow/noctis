#!/usr/bin/env python3
# Kotaemon Gradio API (CVE-2026-69098), shaped on the ghcr.io/cinnamon/kotaemon main-lite image
# (Gradio 4.39). KT_MODE: vuln, patched (type allowlist), nomodels, echo (reflects the request),
# other (not Kotaemon).
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KT_MODE", "patched")
EVENTS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if self.path == "/config":
            deps = [{"api_name": "list_llms"}, {"api_name": "check_connection"}]
            return self._send(200, json.dumps({"version": "4.39.0", "title": "Kotaemon", "dependencies": deps}))
        m = re.fullmatch(r"/call/(list_llms|check_connection)/([0-9a-f]+)", self.path)
        if m and m.group(2) in EVENTS:
            data = EVENTS.pop(m.group(2))
            return self._send(200, "event: complete\ndata: " + json.dumps(data) + "\n\n", "text/event-stream")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other" or self.path not in ("/call/list_llms", "/call/check_connection"):
            return self._send(404, "Not found", "text/plain")
        if self.path == "/call/list_llms":
            rows = [] if MODE == "nomodels" else [["openai", "ChatOpenAI", False], ["ollama", "ChatOpenAI", True]]
            data = [{"headers": ["name", "vendor", "default"], "data": rows, "metadata": None}]
        else:
            name, spec = json.loads(req)["data"]
            head = "- Testing model: %s<br>" % name
            module = spec.split(":", 1)[1].strip().rsplit(".", 1)[0]
            if MODE == "echo":
                data = [head + spec]
            elif MODE == "patched":
                data = [head + "- Connection failed. Got error:\n Type is not allowed"]
            else:
                data = [head + "- Connection failed. Got error:\n No module named '%s'" % module]
        event = os.urandom(16).hex()
        EVENTS[event] = data
        self._send(200, json.dumps({"event_id": event}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
