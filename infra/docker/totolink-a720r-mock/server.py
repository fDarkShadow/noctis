#!/usr/bin/env python3
"""TOTOLINK A720R cstecgi.cgi mock (CVE-2025-60682).

A720R_MODE  "vuln" 4.1.5cu.614, "patched" 4.1.5cu.630, "model" another model on 4.1.5cu.614,
            "locked" status needs a session
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("A720R_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/cgi-bin/cstecgi.cgi":
            return self._send(404, "{}")
        try:
            topic = json.loads(raw)["topicurl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if MODE == "locked":
            return self._send(401, "{}")
        if topic != "getSysStatusCfg":
            return self._send(200, "{}")
        version = "V4.1.5cu.630" if MODE == "patched" else "V4.1.5cu.614"
        model = "A3002RU" if MODE == "model" else "A720R_v2"
        self._send(200, json.dumps({"operationMode": "0", "fmVersion": version, "model": model,
                                    "ssid": "MOCK_SSID", "key": "mock-not-a-secret"}, indent=1))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
