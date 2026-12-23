#!/usr/bin/env python3
"""PowerJob 5.1.2 transport port. Modes: vuln, patched, echo (reflects the request)."""
import base64
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("POWERJOB_MODE", "patched")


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

    def _json(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def do_GET(self):
        self._send(404, "<html><body><h1>Resource not found</h1></body></html>", "text/html; charset=utf-8")

    def do_POST(self):
        data = self._json()
        if self.path != "/friend/process":
            self._send(404, "")
            return
        if MODE == "echo":
            self._send(200, json.dumps({"success": True, "data": data}, separators=(",", ":")))
            return
        args = data.get("args") or [""]
        m = re.fullmatch(r'"NOCTIS"\+\((\d+)L\*(\d+)L\)', str(args[0]))
        if MODE == "vuln" and m:
            result = json.dumps("NOCTIS%d" % (int(m.group(1)) * int(m.group(2))))
            encoded = base64.b64encode(result.encode()).decode().rstrip("=")
            self._send(200, json.dumps({"success": True, "data": encoded}, separators=(",", ":")))
        else:
            self._send(200, '{"success":false,"message":"unauthorized"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
