#!/usr/bin/env python3
"""podinfo mock: the public /api/info document, shaped like the official image's."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PODINFO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/info":
            return self._send(404, '{"code": 404}')
        if MODE == "other":
            return self._send(200, json.dumps({"version": "1.2.0", "revision": "abc", "goarch": "amd64"}, indent=2))
        version = "6.9.0" if MODE == "vuln" else "6.12.0"
        self._send(200, json.dumps({
            "hostname": "mock", "version": version, "revision": "fb3b01be30a3f353b221365cd3b4f9484a0885ea",
            "message": "greetings from podinfo v" + version, "goos": "linux", "goarch": "amd64",
            "runtime": "go1.24.3", "num_goroutine": "6", "num_cpu": "4"}, indent=2))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
