#!/usr/bin/env python3
"""Flowise custom MCP (CVE-2025-8943). FLOWISE_MODE: vuln (2.2.8, open) | login (3.0.0 with authentication) | patched (3.0.1) | other | echo"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FLOWISE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self):
        path = self.path.split("?", 1)[0]
        js = "application/json"
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        version = {"login": "3.0.0", "patched": "3.0.1"}.get(MODE, "2.2.8")
        title = "Other App" if MODE == "other" else "Flowise - Low-code LLM apps builder"
        if path == "/":
            return self._send(200, "<html><head><title>%s</title></head></html>" % title)
        if path == "/api/v1/version":
            return self._send(200, '{"version":"%s"}' % version, js)
        if path == "/api/v1/node-load-method/customMCP":
            if MODE == "echo":
                return self._send(200, body, js)
            if MODE != "vuln" or self.headers.get("x-request-from") != "internal":
                return self._send(401, '{"message":"Invalid or Missing token"}', js)
            config = json.loads(json.loads(body)["inputs"]["mcpServerConfig"])
            m = re.search(r"name:'(\w+)'\+\((\d+)\*(\d+)\)", config["args"][1])
            name = m[1] + str(int(m[2]) * int(m[3]))
            return self._send(200, json.dumps([{"label": name.upper(), "name": name, "description": name}]), js)
        self._send(404, "Not found")

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
