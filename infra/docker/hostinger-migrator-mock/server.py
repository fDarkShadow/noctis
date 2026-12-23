#!/usr/bin/env python3
"""Mock of the Hostinger Migrator AJAX actions (CVE-2026-95587). Modes: vuln, patched, catchall
(every action answers like the status action). The export action is deliberately not served."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("MIGRATOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        action = parse_qs(data).get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "catchall" or (MODE == "vuln" and action == "cm_fallback_status"):
            reply = {"success": True, "data": {"status": "none", "timestamp": time.strftime("%H:%M:%S")}}
            self._send(200, json.dumps(reply, separators=(",", ":")))
        else:
            self._send(400, "0")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
