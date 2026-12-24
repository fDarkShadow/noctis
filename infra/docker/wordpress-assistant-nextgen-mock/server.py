#!/usr/bin/env python3
"""WordPress with the Assistant for NextGEN Gallery plugin.

NGGA_MODE: vuln (open control route), patched (route refuses visitors), readme (route blocked, readme 1.0.9),
query (route only as ?rest_route=), other (WordPress without the plugin), echo (echoes every request).
NGGA_README: Stable tag of the readme.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("NGGA_MODE", "patched")
README = os.environ.get("NGGA_README") or {"vuln": "1.0.9", "readme": "1.0.9", "patched": "1.1.0"}.get(MODE, "")
ROUTE = "/nextgenassistant/v1.0.0/control"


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
        if README and self.path == "/wp-content/plugins/assistant-for-nextgen-gallery/readme.txt":
            self._send(200, "=== Assistant for NextGEN Gallery ===\nStable tag: %s\n" % README, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, json.dumps({"request": self.path, "body": raw, "note": "ngga_invalid_control_request"}))
        by_path = url.path == "/wp-json" + ROUTE
        by_query = url.path == "/" and parse_qs(url.query).get("rest_route") == [ROUTE]
        if MODE == "other" or not (by_query or (by_path and MODE != "query")):
            return self._send(404, '{"code":"rest_no_route"}')
        if MODE in ("patched", "readme"):
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}')
        if not self.headers.get("Authorization"):
            return self._send(200, '{"success":"false","code":"ngga_missing_auth_header"}')
        self._send(200, '{"success":"false","message":"Invalid control request.","code":"ngga_invalid_control_request","line":1}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
