#!/usr/bin/env python3
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("XINFERENCE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # vuln: authentication off, patched: authentication on (401 on protected routes),
    # guarded: version readable but auto-register still protected
    def _denied(self):
        self._send(401, '{"detail":"Not authenticated"}')

    def do_GET(self):
        if self.path == "/v1/cluster/version":
            if MODE not in ("vuln", "guarded"):
                return self._denied()
            return self._send(200, json.dumps({"version": "3.3.0", "full-revisionid": "f2a6e3b16ebfc8ec88f5eac5fa44439babeb71a9"}))
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/v1/models/llm/auto-register":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE != "vuln":
            return self._denied()
        try:
            path = str(json.loads(body)["model_path"])
        except (ValueError, KeyError, TypeError):
            return self._send(400, '{"detail":"model_path field required"}')
        self._send(400, json.dumps({"detail": "config.json not found under %s." % path}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
