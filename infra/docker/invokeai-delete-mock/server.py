#!/usr/bin/env python3
"""InvokeAI image delete mock. INVOKEAI_MODE: vuln, patched (rejects paths), echo."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("INVOKEAI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/api/v1/images/delete":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "echo":
            return self._send(200, data)
        names = json.loads(data).get("image_names", [])
        if MODE == "patched":
            names = [n for n in names if "/" not in n]
        self._send(200, json.dumps({"deleted_images": names}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
