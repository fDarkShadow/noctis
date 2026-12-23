#!/usr/bin/env python3
"""Apache Answer mock (CVE-2026-24735), modelled on apache/answer 1.7.1 / 2.0.0.

ANSWER_MODE: vuln, patched, private (vulnerable build that requires login) or other (same list reply, another product).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ANSWER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        denied = {"code": 401, "reason": "base.unauthorized_error", "msg": "Unauthorized.", "data": None}
        if path == "/answer/api/v1/siteinfo" and MODE != "other":
            version, revision = ("2.0.0", "fca80ab") if MODE == "patched" else ("1.7.1", "3000e3a")
            self._send(200, {"code": 200, "reason": "base.success", "msg": "Success.",
                             "data": {"general": {"name": "mock"}, "version": version, "revision": revision}})
        elif path == "/answer/api/v1/revisions" and query.startswith("object_id="):
            if MODE in ("patched", "private"):
                self._send(401, denied)
            else:
                self._send(200, {"code": 200, "reason": "base.success", "msg": "Success.", "data": []})
        else:
            self._send(404, {"code": 404, "reason": "base.request_format_error"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
