#!/usr/bin/env python3
"""Portabase TUS upload webhook mock (CVE-2026-67449).

PORTABASE_MODE  vuln           1.21.1: the webhook runs for anyone and accepts any X-File-Path
                patched        1.21.2: nginx refuses /api/tus/hooks with its 404 page
                patched_direct 1.21.2 without nginx: the path is refused with 400
                echo           another server that reflects the request body with a 500
Nothing is ever written.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PORTABASE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(500, raw)
        if self.path != "/api/tus/hooks" or MODE == "patched":
            return self._send(404, "<html>\n<head><title>404 Not Found</title></head>\n</html>\n", "text/html")
        try:
            body = json.loads(raw)
            header = body["Event"]["HTTPRequest"]["Header"]
            upload = body["Event"]["Upload"]
            if header.get("X-Status", [""])[0] != "success" or body["Type"] != "post-receive":
                return self._send(200, "{}")
            path = header["X-File-Path"][0]
        except (ValueError, KeyError, TypeError, IndexError):
            return self._send(500, '{"error":"Internal server error"}')
        if MODE == "patched_direct":
            return self._send(400, '{"error":"Invalid file path"}')
        if path:
            return self._send(500, json.dumps(
                {"error": "Upload file not found: /data/private/uploads/tmp/" + str(upload["ID"])},
                separators=(",", ":")))
        return self._send(200, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
