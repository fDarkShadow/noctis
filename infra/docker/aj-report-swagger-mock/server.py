#!/usr/bin/env python3
"""AJ-Report swagger-ui bypass (CVE-2024-7314). No script is evaluated: only the product of two numbers.

AJREPORT_SW_MODE: vuln / patched (no swagger-ui exemption) / other (a catch-all site that reflects the request).
"""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AJREPORT_SW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=(), head=False):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, '{"code":"User.credentials.expired"} ' + raw)
        route = os.environ.get("AJREPORT_CONTEXT", "") + "/dataSetParam/verification"
        denied = {"code": "User.credentials.expired", "message": "The Token has expired"}
        if self.path.split(";")[0] != route:
            return self._send(404, '{"status":404}', "application/json")
        if MODE != "vuln" or "swagger-ui" not in self.path:
            return self._json(denied)
        m = re.search(r"'NOCTIS' \+ \((\d+) \* (\d+)\)", raw)
        if not m:
            return self._json({"code": "500", "message": "script error"})
        data = "NOCTIS%d" % (int(m[1]) * int(m[2]))
        self._json({"code": "200", "message": "ok", "args": None, "ext": None, "data": data})

    def _json(self, obj):
        self._send(200, json.dumps(obj, separators=(",", ":")), "application/json;charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
