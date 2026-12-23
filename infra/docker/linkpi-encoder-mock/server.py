#!/usr/bin/env python3
"""LinkPi ENC1 encoder mock: config files, upgrade.php (CVE-2026-155912) and relay.php (CVE-2026-155911)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: build 20260930, no session check. patched: fixed web interface (401) on the same build.
# old: build 20260531, which answers alike but is not injectable.
MODE = os.environ.get("LINKPI_MODE", "patched")
BUILD = "20260531" if MODE == "old" else "20260930"
MODEL = os.environ.get("LINKPI_MODEL", "ENC1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/config/hardware.json":
            return self._send(200, json.dumps({"fac": "EX2", "model": MODEL, "chip": "HI3520DV400"}, indent=4))
        if self.path == "/config/version.json":
            return self._send(200, json.dumps({"app": "2.0.0 build 20220512_869", "sys": "5.4.0 build " + BUILD}, indent=4))
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/link/relay.php":  # CVE-2026-155911
            if MODE == "patched":
                return self._send(401, '{"data":"","status":"error","msg":"not logged in"}')
            return self._send(200, json.dumps({"data": "2026-09-30 12:00:00", "status": "success", "msg": "ok"}, indent=4))
        if self.path != "/link/upgrade.php":
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched":
            return self._send(401, '{"data":"","status":"error","msg":"login required"}')
        self._send(200, '{"size":0}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
