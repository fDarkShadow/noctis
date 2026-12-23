#!/usr/bin/env python3
"""lamp-cloud mock (CVE-2026-91996), generator service behind the gateway. LAMP_MODE: vuln, patched (token required),
other (an API that echoes a JSON object with some of the same words)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LAMP_MODE", "patched")
PROPS = {"java.version": "17.0.9", "java.class.path": "/app/lamp-generator-server.jar", "user.dir": "/app",
         "os.name": "Linux"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(200, '{"code":0,"message":"java.version, java.class.path and user.dir are not available"}')
        if self.path != "/generator/defGenProject/anno/getProperties":
            return self._send(404, '{"code":404,"msg":"Not Found"}')
        if MODE == "patched":
            return self._send(200, '{"code":40001,"data":null,"msg":"Token is missing","isSuccess":false}')
        self._send(200, json.dumps({"code": 0, "data": PROPS, "msg": "ok", "isSuccess": True}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
