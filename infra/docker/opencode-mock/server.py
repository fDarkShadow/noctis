#!/usr/bin/env python3
"""OpenCode server mock (CVE-2026-22812), replies copied from opencode-ai 1.0.215 and 1.0.216.

MOCK_VARIANT=old is a release up to 1.0.142: no health endpoint and no "home" in /path.
MOCK_VARIANT=nocors is an old version without the permissive CORS header; MOCK_VARIANT=catchall
answers every path with 200, the CORS header and an unrelated JSON document.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("OPENCODE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cors = {"Access-Control-Allow-Origin": "*"} if VULN and VARIANT != "nocors" else {}
        path = urlsplit(self.path).path
        js = "application/json"
        if VARIANT == "catchall":
            return self._send(200, '{"ok":true}', js, {"Access-Control-Allow-Origin": "*"})
        if VARIANT == "old" and path == "/path":
            return self._send(200, '{"state":"/s","config":"/c","worktree":"/srv/app","directory":"/srv/app"}', js, cors)
        if VARIANT == "old":
            return self._send(404, "Not Found", "text/plain", cors)
        if path == "/global/health":
            version = "1.0.215" if VULN else "1.0.216"
            return self._send(200, '{"healthy":true,"version":"%s"}' % version, js, cors)
        if path == "/path":
            return self._send(200, json.dumps({"home": "/home/dev", "state": "/home/dev/.local/state/opencode",
                                               "config": "/home/dev/.config/opencode", "worktree": "/srv/app",
                                               "directory": "/srv/app"}, separators=(",", ":")), js, cors)
        return self._send(404, "Not Found", "text/plain", cors)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
