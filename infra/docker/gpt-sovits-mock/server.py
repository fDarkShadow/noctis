#!/usr/bin/env python3
"""GPT-SoVITS api.py mock. SOVITS_MODE: vuln | patched (authentication) | other (other API)."""
import os
import json
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SOVITS_MODE", "patched")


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

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/openapi.json":
            paths = {"/": {}, "/control": {}, "/change_refer": {}, "/set_model": {}}
            if MODE == "other":
                paths = {"/": {}, "/set_model": {}}
            return self._send(200, json.dumps({"openapi": "3.1.0", "paths": paths}, separators=(",", ":")),
                              "application/json")
        if u.path != "/set_model":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if MODE == "patched":
            return self._send(401, '{"detail":"Not authenticated"}', "application/json")
        path = parse_qs(u.query).get("gpt_model_path", [""])[0]
        message = "[Errno 2] No such file or directory: '%s'" % path
        self._send(400, json.dumps({"code": 400, "message": message}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
