#!/usr/bin/env python3
# Mock of the DocsGPT API.
# DOCSGPT_MODE: vuln (0.15.0) | patched (0.16.0: sandboxed, /api/health) | old (0.14.0) | lookalike (only /api/config) | other
import json, os, re, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DOCSGPT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    prompts = {}

    def do_GET(self):
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if self.path == "/api/config":
            return self._send(200, '{"auth_type":null,"requires_auth":false}')
        if MODE == "lookalike":
            return self._send(404, "Not found", "text/plain")
        if self.path == "/swagger.json":
            paths = {"/api/create_prompt": {}, "/stream": {}}
            if MODE != "old":
                paths["/api/connectors/auth"] = {}
            if MODE == "patched":
                paths["/api/health"] = {}
            return self._send(200, json.dumps({"swagger": "2.0", "info": {"title": "DocsGPT API"}, "paths": paths}))
        if self.path == "/api/health" and MODE == "patched":
            return self._send(200, '{"status":"ok"}')
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self._body()
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        data = json.loads(body or "{}")
        if self.path == "/api/create_prompt":
            pid = "6b2bd0526593826eb39f5b59"
            self.prompts[pid] = data["content"]
            return self._send(200, json.dumps({"id": pid}))
        if self.path == "/api/delete_prompt":
            self.prompts.pop(data.get("id"), None)
            return self._send(200, '{"success":true}')
        if self.path == "/stream":
            m = re.search(r"urlopen\('(http://[^']+)'\)", self.prompts.get(data.get("prompt_id"), ""))
            if MODE != "patched" and m:
                try:
                    urllib.request.urlopen(m[1], timeout=5)
                except OSError:
                    pass
                return self._send(200, 'data: {"type": "end"}\n\n', "text/event-stream")
            return self._send(400, 'data: {"type": "error", "error": "Unknown error occurred"}\n\n', "text/event-stream")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
