#!/usr/bin/env python3
"""Plane mock (CVE-2026-30244). PLANE_MODE: vuln (1.2.1), patched (1.2.2), other (an unrelated app that answers
HTTP 500 with the same text but no Plane instance endpoint). Replies copied from makeplane/plane-backend."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PLANE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/instances/" and MODE != "other":
            version = "1.2.1" if MODE == "vuln" else "1.2.2"
            return self._send(200, {"config": {"is_magic_login_enabled": True},
                                    "instance": {"instance_name": "Plane Community Edition", "current_version": version}})
        if re.fullmatch(r"/api/public/anchor/[^/]+/members/", path):
            if MODE == "patched":
                return self._send(404, {"error": "Invalid anchor"})
            return self._send(500, {"error": "Something went wrong please try again later"})
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
