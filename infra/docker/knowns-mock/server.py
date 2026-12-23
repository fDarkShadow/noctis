#!/usr/bin/env python3
"""Knowns web server. Modes: vuln, patched, echo, no_template."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KNOWNS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/auth/status":
            self._send(200, {"authenticated": False, "protected": False})
        elif path == "/api/templates":
            if MODE == "no_template":
                self._send(200, {"count": 0, "templates": []})
            else:
                self._send(200, {"count": 1, "templates": [{"name": "component", "promptCount": 1, "fileCount": 1}]})
        else:
            self._send(404, "404 page not found", "text/plain")

    def do_POST(self):
        data = self._body()
        target = str(data.get("templateFile", ""))
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if self.path != "/api/templates/preview" or data.get("name") != "component":
            self._send(404, {"error": "template not found"})
        elif MODE == "echo":
            self._send(200, {"files": [{"path": target, "content": passwd}]})
        elif MODE == "patched" and ".." in target:
            self._send(400, {"error": "invalid template file path"})
        elif MODE == "vuln" and target.startswith("../") and target.endswith("etc/passwd"):
            self._send(200, {"files": [{"path": target, "content": passwd}]})
        else:
            self._send(404, {"error": "template file not found: " + target})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
