#!/usr/bin/env python3
"""Streamit plugin mock (CVE-2026-126119). MOCK_MODE: vuln, patched (1.3.10),
catchall (every request answers success without the value), other (not Streamit)."""
import os
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")))

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"success":true,"data":[]}')
        if not self.path.startswith("/wp-admin/admin-ajax.php?") or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        m = re.search(r"argument%5Bnoctis%5D=([0-9a-f-]+)", self.path)
        if MODE == "vuln" and m and "action=streamit_ajax_get&route_name=streamit_ajax_select2&callback=wp_send_json_success" in self.path:
            return self._json(200, {"success": True, "data": {"noctis": m.group(1)}})
        self._json(200, {"success": False, "data": "Permission denied"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
