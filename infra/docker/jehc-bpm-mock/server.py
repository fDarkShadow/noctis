#!/usr/bin/env python3
"""JEHC-BPM actuator routes. Modes: vuln, patched (login required), echo, gateway (forwarding route only)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from mocklib import serve

MODE = os.environ.get("JEHC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")


class Jehc(Handler):
    def do_POST(self):
        body = self._body()
        if MODE == "echo":
            self._send(200, body, "application/json")
            return
        params = None
        if self.path == "/actuator/info/executeExec" and MODE != "gateway":
            params = json.loads(body)
        elif self.path == "/server/executeExec" and MODE == "gateway":
            params = json.loads(body)["execParams"]
        if MODE == "patched":
            self._send(200, '{"status":401,"message":"login required","success":false,"data":null}', "application/json")
        elif params is not None and list(params.values()) == ["expr", "48271", "*", "7919"]:
            self._send(200, json.dumps({"status": 200, "message": "ok", "success": True, "data": "%d\n" % (48271 * 7919)}), "application/json")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Jehc, HTTPServer)
