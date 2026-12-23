#!/usr/bin/env python3
"""WordPress with All In One Image Viewer Block (CVE-2026-1294).

WPIV_MODE: vuln (1.0.2), patched (1.0.3), absent (plugin not installed) or echo (catch-all server).
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("WPIV_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, ("<pre>" + self.requestline + "</pre>").encode(), "text/html")
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path != "/" or query.get("rest_route") != ["/bpivb/v1/image-proxy"] or MODE == "absent":
            return self._send(404, {"code": "rest_no_route", "data": {"status": 404}})
        if MODE == "patched":
            return self._send(400, {"code": "rest_invalid_param", "message": "Invalid parameter(s): url",
                                    "data": {"status": 400}})
        target = query.get("url", [""])[0]
        failed = {"code": "fetch_failed", "message": "Failed to fetch image", "data": {"status": 500}}
        if not target.startswith(("http://", "https://")):
            return self._send(500, failed)
        try:
            with urllib.request.urlopen(target, timeout=5) as resp:
                return self._send(200, resp.read(), resp.headers.get("Content-Type", "text/plain"))
        except Exception:
            return self._send(500, failed)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
