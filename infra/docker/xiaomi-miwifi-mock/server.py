#!/usr/bin/env python3
"""Xiaomi MiWiFi sysapihttpd mock (CVE-2026-135497).

MIWIFI_MODE: vuln | patched | catchall (passwd on every path) | other (not a Mi Router, same traversal).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MIWIFI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/ash\ndaemon:*:1:1:daemon:/var:/bin/false\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/cgi-bin/luci/api/xqsystem/init_info" and MODE != "other":
            info = {"code": 0, "hardware": "R3", "romversion": "2.26.40" if MODE != "patched" else "2.26.41"}
            return self._send(200, json.dumps(info), "application/json")
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE in ("vuln", "other") and self.path == "/api-third-party/download/extdisks../etc/passwd":
            return self._send(200, PASSWD, "application/octet-stream")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
